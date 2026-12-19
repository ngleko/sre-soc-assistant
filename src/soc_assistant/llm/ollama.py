"""Thin, typed client for the Ollama native API.

Why the native API (``/api/chat``) rather than the OpenAI-compatible one:

* ``format`` accepts a full JSON Schema, so generation is *constrained* to the schema
  (a 7B model cannot "forget" a field or invent an enum value);
* ``options.num_ctx`` can be set per request. Ollama's default window is small and longer
  prompts are **silently truncated from the start** -- exactly where the system rules live;
* the response reports real token counts and timings, which feed the cost/energy metrics.

qwen3 is a *reasoning* model: by default it thinks before it answers, which costs minutes on
CPU. Measured on qwen3:30b-a3b (Ollama 0.40): ``think: false`` alone still lets it reason
aloud in the answer; ``/no_think`` alone moves the reasoning to the hidden ``thinking`` field
(and once flipped the verdict); ``think: false`` + ``/no_think`` + a JSON Schema answers
straight away (~10 s instead of 2-5 min). Both switches are therefore sent by default.
"""

from __future__ import annotations

import logging
import socket
import time
import urllib.request
from collections.abc import Callable
from typing import Any, Generic, Literal, Self, TypeVar

import httpx
from pydantic import BaseModel, Field, ValidationError

from soc_assistant.config import Settings, get_settings

logger = logging.getLogger(__name__)

T = TypeVar("T", bound=BaseModel)

_NS_PER_S = 1_000_000_000
# Above this share of num_ctx we assume Ollama had to drop part of the prompt.
_TRUNCATION_RATIO = 0.98


class LLMError(RuntimeError):
    """The LLM server could not be reached or returned an error."""


class StructuredOutputError(LLMError):
    """The model never produced output matching the requested schema."""

    def __init__(self, message: str, attempts: list[str]) -> None:
        super().__init__(message)
        self.attempts = attempts


class ChatMessage(BaseModel):
    role: Literal["system", "user", "assistant"]
    content: str


class LLMUsage(BaseModel):
    """Token and timing accounting for one call, as reported by Ollama."""

    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_s: float = 0.0
    load_s: float = 0.0
    prompt_eval_s: float = 0.0
    eval_s: float = 0.0
    context_truncated: bool = False

    def __add__(self, other: LLMUsage) -> LLMUsage:
        return LLMUsage(
            prompt_tokens=self.prompt_tokens + other.prompt_tokens,
            completion_tokens=self.completion_tokens + other.completion_tokens,
            total_s=self.total_s + other.total_s,
            load_s=self.load_s + other.load_s,
            prompt_eval_s=self.prompt_eval_s + other.prompt_eval_s,
            eval_s=self.eval_s + other.eval_s,
            context_truncated=self.context_truncated or other.context_truncated,
        )


class LLMResponse(BaseModel):
    model: str
    content: str
    usage: LLMUsage


class StructuredResult(BaseModel, Generic[T]):
    """A schema-validated answer plus how much it cost to obtain it."""

    value: T
    attempts: int = Field(ge=1)
    usage: LLMUsage
    model: str


class ChatClient:
    """What every LLM backend offers: one chat turn, and schema-validated answers on top of it."""

    settings: Settings

    def chat(
        self,
        messages: list[ChatMessage],
        *,
        json_schema: dict[str, Any] | None = None,
        num_ctx: int | None = None,
        model: str | None = None,
    ) -> LLMResponse:
        raise NotImplementedError

    def list_models(self) -> list[str]:
        raise NotImplementedError

    def close(self) -> None:
        """Release the HTTP connections."""

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _with_suffix(self, messages: list[ChatMessage]) -> list[dict[str, str]]:
        """Messages as sent: the prompt suffix goes on the last user message only."""
        sent = [m.model_dump() for m in messages]
        suffix = self.settings.llm_prompt_suffix.strip()
        if suffix and sent and sent[-1]["role"] == "user":
            sent[-1]["content"] = f"{sent[-1]['content'].rstrip()}\n\n{suffix}"
        return sent

    def structured(
        self,
        messages: list[ChatMessage],
        schema: type[T],
        *,
        max_retries: int | None = None,
        num_ctx: int | None = None,
        json_schema: dict[str, Any] | None = None,
    ) -> StructuredResult[T]:
        """Ask for an answer matching ``schema``; on failure, feed the error back and retry.

        Constrained decoding guarantees the JSON *shape*; Pydantic still enforces what a
        schema cannot express to the server (custom validators, cross-field rules).
        ``json_schema`` replaces the schema sent to the server, e.g. to add per-request ``enum``
        lists (the event aliases of *this* incident) to a static model.
        """
        retries = self.settings.structured_max_retries if max_retries is None else max_retries
        history = list(messages)
        raw_attempts: list[str] = []
        usage = LLMUsage()
        model_name = self.settings.llm_model
        for _attempt in range(retries + 1):
            response = self.chat(
                history, json_schema=json_schema or schema.model_json_schema(), num_ctx=num_ctx
            )
            usage = usage + response.usage
            model_name = response.model
            raw_attempts.append(response.content)
            try:
                value = schema.model_validate_json(response.content)
            except ValidationError as exc:
                logger.info("Structured output rejected (%d error(s)), retrying", exc.error_count())
                history += [
                    ChatMessage(role="assistant", content=response.content),
                    ChatMessage(role="user", content=_repair_prompt(exc)),
                ]
                continue
            return StructuredResult(
                value=value, attempts=len(raw_attempts), usage=usage, model=model_name
            )
        raise StructuredOutputError(
            f"No valid {schema.__name__} after {len(raw_attempts)} attempt(s)", raw_attempts
        )


# TCP keepalive: the kernel probes an idle connection after 30 s, every 15 s, and gives up after
# 6 unanswered probes. A server that vanished (VPN dropped, host rebooted, NAT entry expired)
# is then seen within about two minutes, while a slow CPU answer is never cut: the server's
# kernel answers the probes while the model computes. Without it, only the request timeout
# (SOCA_REQUEST_TIMEOUT_S, 15 min by default) ends a call on a dead connection.
_KEEPALIVE = [
    (socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1),
    *(
        [
            (socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, 30),
            (socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 15),
            (socket.IPPROTO_TCP, socket.TCP_KEEPCNT, 6),
        ]
        if hasattr(socket, "TCP_KEEPIDLE")  # Linux; elsewhere the system's defaults apply
        else []
    ),
]


def keepalive_transport(url: str) -> httpx.HTTPTransport:
    """A transport with TCP keepalive that still honours HTTPS_PROXY / HTTP_PROXY / NO_PROXY.

    httpx ignores the proxy variables once a transport is given, so they are applied here: a
    hosted model behind a company proxy stays reachable.
    """
    target = httpx.URL(url)
    proxies = urllib.request.getproxies()
    proxy = proxies.get(target.scheme)
    if proxy and urllib.request.proxy_bypass(target.host):
        proxy = None
    return httpx.HTTPTransport(socket_options=_KEEPALIVE, proxy=proxy or None)


class OllamaClient(ChatClient):
    """Synchronous Ollama client. Inject ``http`` in tests (e.g. with ``respx``)."""

    def __init__(
        self,
        settings: Settings | None = None,
        http: httpx.Client | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ):
        self.settings = settings or get_settings()
        self._sleep = sleep
        self._http = http or httpx.Client(
            base_url=str(self.settings.ollama_host).rstrip("/"),
            timeout=self.settings.request_timeout_s,
            transport=keepalive_transport(str(self.settings.ollama_host)),
        )

    # ------------------------------------------------------------------ plumbing
    def _post(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        attempts = self.settings.llm_max_http_retries + 1
        for attempt in range(1, attempts + 1):
            try:
                response = self._http.post(path, json=payload)
                response.raise_for_status()
            except httpx.TransportError as exc:
                # A reset, a VPN that reconnects, a server restarting: a chat call is safe to
                # repeat, so one bad moment of the network does not end a long run.
                if attempt == attempts:
                    raise LLMError(
                        f"Ollama unreachable at {self.settings.ollama_host}: {exc}"
                    ) from exc
                pause = min(2.0**attempt, 60.0)
                logger.warning(
                    "Ollama unreachable (%s), retrying in %.0f s (%d/%d)",
                    type(exc).__name__,
                    pause,
                    attempt,
                    attempts - 1,
                )
                self._sleep(pause)
                continue
            except httpx.HTTPStatusError as exc:
                raise LLMError(
                    f"Ollama {path} -> HTTP {exc.response.status_code}: {exc.response.text[:300]}"
                ) from exc
            except httpx.HTTPError as exc:
                raise LLMError(f"Ollama unreachable at {self.settings.ollama_host}: {exc}") from exc
            data: dict[str, Any] = response.json()
            return data
        raise AssertionError("unreachable")  # pragma: no cover

    def _usage(self, data: dict[str, Any], num_ctx: int) -> LLMUsage:
        prompt_tokens = int(data.get("prompt_eval_count") or 0)
        truncated = prompt_tokens >= int(num_ctx * _TRUNCATION_RATIO)
        if truncated:
            logger.warning(
                "Prompt used %d/%d context tokens: Ollama probably truncated it. "
                "Raise SOCA_NUM_CTX or shrink the prompt.",
                prompt_tokens,
                num_ctx,
            )
        return LLMUsage(
            prompt_tokens=prompt_tokens,
            completion_tokens=int(data.get("eval_count") or 0),
            total_s=(data.get("total_duration") or 0) / _NS_PER_S,
            load_s=(data.get("load_duration") or 0) / _NS_PER_S,
            prompt_eval_s=(data.get("prompt_eval_duration") or 0) / _NS_PER_S,
            eval_s=(data.get("eval_duration") or 0) / _NS_PER_S,
            context_truncated=truncated,
        )

    # ------------------------------------------------------------------ public API
    def list_models(self) -> list[str]:
        """Names of the models available on the server."""
        try:
            response = self._http.get("/api/tags")
            response.raise_for_status()
        except httpx.HTTPError as exc:
            raise LLMError(f"Ollama unreachable at {self.settings.ollama_host}: {exc}") from exc
        return [m["name"] for m in response.json().get("models", [])]

    def chat(
        self,
        messages: list[ChatMessage],
        *,
        json_schema: dict[str, Any] | None = None,
        num_ctx: int | None = None,
        model: str | None = None,
    ) -> LLMResponse:
        """One non-streaming chat turn. ``json_schema`` constrains the output."""
        ctx = num_ctx or self.settings.num_ctx
        payload: dict[str, Any] = {
            "model": model or self.settings.llm_model,
            "messages": self._with_suffix(messages),
            "stream": False,
            "keep_alive": self.settings.keep_alive,
            "options": {
                "num_ctx": ctx,
                "temperature": self.settings.temperature,
                "seed": self.settings.seed,
            },
        }
        if self.settings.llm_think is not None:
            payload["think"] = self.settings.llm_think
        if json_schema is not None:
            payload["format"] = json_schema
        data = self._post("/api/chat", payload)
        return LLMResponse(
            model=data.get("model", payload["model"]),
            content=(data.get("message") or {}).get("content", ""),
            usage=self._usage(data, ctx),
        )

    def embed(self, texts: list[str], *, model: str | None = None) -> list[list[float]]:
        """Embed a batch of texts (``/api/embed``)."""
        data = self._post(
            "/api/embed",
            {
                "model": model or self.settings.embed_model,
                "input": texts,
                "keep_alive": self.settings.keep_alive,
            },
        )
        embeddings: list[list[float]] = data.get("embeddings", [])
        if len(embeddings) != len(texts):
            raise LLMError(f"Expected {len(texts)} embeddings, got {len(embeddings)}")
        return embeddings

    def close(self) -> None:
        self._http.close()


def _repair_prompt(error: ValidationError) -> str:
    """Turn a validation error into a short, actionable correction request."""
    problems = [
        f"- {'.'.join(str(p) for p in err['loc']) or '<root>'}: {err['msg']}"
        for err in error.errors()[:10]
    ]
    return (
        "Your previous answer was rejected by the validator:\n"
        + "\n".join(problems)
        + "\nReturn the corrected JSON object only, with every other field unchanged."
    )
