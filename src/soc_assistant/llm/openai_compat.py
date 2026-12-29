"""Client for any server speaking the OpenAI chat-completions API.

The assistant must not depend on one model or one vendor: whoever deploys it picks the model.
Most servers speak this API: hosted ones (NVIDIA build.nvidia.com, OpenAI, Mistral, Azure) and
self-hosted ones (vLLM, llama.cpp, LM Studio, and Ollama itself under ``/v1``).

Differences with the Ollama client, measured on NVIDIA's endpoint (2026-12-16):

* the JSON Schema goes in ``response_format`` (OpenAI) or ``guided_json`` (vLLM, NIM); both
  constrained ``nemotron-3-ultra-550b-a55b`` and ``qwen4-35b-a3b``, but ``guided_json`` let
  qwen4 spend its whole token budget thinking. ``response_format`` is the default;
* reasoning models think before answering unless told not to: ``reasoning_effort: "none"``
  switched it off on both models (calls 3 to 5 times faster), so ``SOCA_LLM_THINK=false``
  sends it;
* the context window is the server's: ``num_ctx`` is not sent and truncation is not visible;
* free hosted tiers limit the request rate (about 40 per minute on NVIDIA's): HTTP 429 and 5xx
  answers are retried with a growing pause, honouring ``Retry-After``; so are network errors
  (a TLS handshake timeout once ended a 26-case red-team run after 5 cases).
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from typing import Any

import httpx

from soc_assistant.config import Settings, get_settings
from soc_assistant.llm.ollama import (
    ChatClient,
    ChatMessage,
    LLMError,
    LLMResponse,
    LLMUsage,
    keepalive_transport,
)

logger = logging.getLogger(__name__)

_RETRY_STATUS = frozenset({429, 500, 502, 503, 504})
_FENCE = "```"


class OpenAICompatibleClient(ChatClient):
    """Synchronous client for ``/chat/completions``. Inject ``http`` in tests."""

    def __init__(
        self,
        settings: Settings | None = None,
        http: httpx.Client | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.settings = settings or get_settings()
        if self.settings.llm_base_url is None:
            raise LLMError("SOCA_LLM_BASE_URL is required when SOCA_LLM_PROVIDER=openai")
        headers = {}
        if self.settings.llm_api_key is not None:
            headers["Authorization"] = f"Bearer {self.settings.llm_api_key.get_secret_value()}"
        self._http = http or httpx.Client(
            base_url=str(self.settings.llm_base_url).rstrip("/"),
            headers=headers,
            timeout=self.settings.request_timeout_s,
            transport=keepalive_transport(str(self.settings.llm_base_url)),
        )
        self._sleep = sleep

    @property
    def where(self) -> str:
        return str(self.settings.llm_base_url)

    def _request(self, method: str, path: str, payload: dict[str, Any] | None = None) -> Any:
        attempts = self.settings.llm_max_http_retries + 1
        for attempt in range(1, attempts + 1):
            try:
                response = self._http.request(method, path, json=payload)
            except httpx.TransportError as exc:
                # Network trouble (TLS handshake or connection timeout, reset): a chat call is
                # safe to repeat, so one bad moment of the network does not end a long run.
                if attempt == attempts:
                    raise LLMError(f"LLM server unreachable at {self.where}: {exc}") from exc
                pause = min(2.0**attempt, 60.0)
                logger.warning(
                    "LLM server unreachable (%s), retrying in %.0f s (%d/%d)",
                    type(exc).__name__,
                    pause,
                    attempt,
                    attempts - 1,
                )
                self._sleep(pause)
                continue
            except httpx.HTTPError as exc:
                raise LLMError(f"LLM server unreachable at {self.where}: {exc}") from exc
            if response.status_code in _RETRY_STATUS and attempt < attempts:
                pause = _retry_after(response) or min(2.0**attempt, 60.0)
                logger.warning(
                    "LLM server answered HTTP %d, retrying in %.0f s (%d/%d)",
                    response.status_code,
                    pause,
                    attempt,
                    attempts - 1,
                )
                self._sleep(pause)
                continue
            if response.is_error:
                raise LLMError(
                    f"LLM server {path} -> HTTP {response.status_code}: {response.text[:300]}"
                )
            return response.json()
        raise AssertionError("unreachable")  # pragma: no cover

    def list_models(self) -> list[str]:
        data = self._request("GET", "/models")
        return [m["id"] for m in data.get("data", [])]

    def chat(
        self,
        messages: list[ChatMessage],
        *,
        json_schema: dict[str, Any] | None = None,
        num_ctx: int | None = None,  # the server's window applies
        model: str | None = None,
    ) -> LLMResponse:
        """One chat turn. ``json_schema`` constrains the output."""
        payload: dict[str, Any] = {
            "model": model or self.settings.llm_model,
            "messages": self._with_suffix(messages),
            "temperature": self.settings.temperature,
            "seed": self.settings.seed,
            "max_tokens": self.settings.llm_max_tokens,
        }
        if self.settings.llm_think is False:
            payload["reasoning_effort"] = "none"
        if json_schema is not None:
            if self.settings.llm_json_mode == "guided_json":
                payload["guided_json"] = json_schema
            else:
                payload["response_format"] = {
                    "type": "json_schema",
                    "json_schema": {"name": "answer", "schema": json_schema},
                }
        payload.update(self.settings.llm_extra_body)
        start = time.perf_counter()
        data = self._request("POST", "/chat/completions", payload)
        elapsed = time.perf_counter() - start
        choice = (data.get("choices") or [{}])[0]
        content = (choice.get("message") or {}).get("content") or ""
        if choice.get("finish_reason") == "length":
            logger.warning(
                "The answer hit max_tokens (%d): raise SOCA_LLM_MAX_TOKENS",
                self.settings.llm_max_tokens,
            )
        usage = data.get("usage") or {}
        return LLMResponse(
            model=data.get("model", payload["model"]),
            content=_unfence(content),
            usage=LLMUsage(
                prompt_tokens=int(usage.get("prompt_tokens") or 0),
                completion_tokens=int(usage.get("completion_tokens") or 0),
                total_s=elapsed,
            ),
        )

    def close(self) -> None:
        self._http.close()


def _retry_after(response: httpx.Response) -> float | None:
    try:
        return min(float(response.headers.get("retry-after", "")), 120.0)
    except ValueError:
        return None


def _unfence(content: str) -> str:
    """Some servers wrap JSON in a Markdown code block even when a schema is given."""
    # Plain string operations, linear in the answer's length. The regular expression they replace
    # backtracked: a fence opened, then whitespace, never closed, took minutes to reject.
    text = content.strip()
    if len(text) < 2 * len(_FENCE) or not (text.startswith(_FENCE) and text.endswith(_FENCE)):
        return text
    inner = text[len(_FENCE) : -len(_FENCE)]
    return inner.removeprefix("json").strip()
