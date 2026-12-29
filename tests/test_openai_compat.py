"""OpenAI-compatible backend: what is sent, how answers and rate limits are handled."""

from __future__ import annotations

import json
import time

import httpx
import pytest
import respx
from pydantic import BaseModel

from soc_assistant.config import Settings
from soc_assistant.llm import (
    ChatMessage,
    LLMError,
    OllamaClient,
    OpenAICompatibleClient,
    chat_client,
)
from soc_assistant.llm.openai_compat import _unfence

BASE = "https://llm.test/v1"
USER = [ChatMessage(role="user", content="classify")]


class Verdict(BaseModel):
    verdict: str


def _settings(**overrides: object) -> Settings:
    values: dict[str, object] = {
        "llm_provider": "openai",
        "llm_base_url": BASE,
        "llm_api_key": "nvapi-test",
        "llm_model": "qwen/qwen4-35b-a3b",
        "llm_prompt_suffix": "",
        **overrides,
    }
    return Settings.model_validate(values)


def _client(pauses: list[float] | None = None, **overrides: object) -> OpenAICompatibleClient:
    sleep = pauses.append if pauses is not None else (lambda _: None)
    return OpenAICompatibleClient(_settings(**overrides), sleep=sleep)


def _answer(content: str, finish: str = "stop") -> dict[str, object]:
    return {
        "model": "qwen/qwen4-35b-a3b",
        "choices": [
            {"message": {"role": "assistant", "content": content}, "finish_reason": finish}
        ],
        "usage": {"prompt_tokens": 120, "completion_tokens": 30},
    }


@respx.mock
def test_chat_sends_the_schema_and_switches_reasoning_off() -> None:
    route = respx.post(f"{BASE}/chat/completions").respond(json=_answer('{"verdict":"x"}'))
    result = _client().structured(USER, Verdict)
    sent = json.loads(route.calls.last.request.read())
    assert route.calls.last.request.headers["authorization"] == "Bearer nvapi-test"
    assert sent["response_format"]["json_schema"]["schema"]["required"] == ["verdict"]
    assert sent["reasoning_effort"] == "none"  # SOCA_LLM_THINK=false
    assert (sent["temperature"], sent["seed"], sent["max_tokens"]) == (0.0, 42, 4096)
    assert "num_ctx" not in json.dumps(sent)  # the server's window applies
    assert result.value.verdict == "x"
    assert (result.usage.prompt_tokens, result.usage.completion_tokens) == (120, 30)


@respx.mock
def test_guided_json_mode_and_extra_fields() -> None:
    route = respx.post(f"{BASE}/chat/completions").respond(json=_answer('{"verdict":"x"}'))
    client = _client(
        llm_json_mode="guided_json",
        llm_think=None,
        llm_extra_body={"chat_template_kwargs": {"enable_thinking": False}},
    )
    client.structured(USER, Verdict)
    sent = json.loads(route.calls.last.request.read())
    assert sent["guided_json"]["required"] == ["verdict"]
    assert "response_format" not in sent
    assert "reasoning_effort" not in sent  # think=None sends nothing
    assert sent["chat_template_kwargs"] == {"enable_thinking": False}


@respx.mock
def test_json_wrapped_in_a_code_block_is_accepted() -> None:
    respx.post(f"{BASE}/chat/completions").respond(json=_answer('```json\n{"verdict": "x"}\n```'))
    assert _client().structured(USER, Verdict).value.verdict == "x"


@pytest.mark.parametrize(
    ("content", "expected"),
    [
        ('```json\n{"a": 1}\n```', '{"a": 1}'),
        ('  ```\n{"a": 1}\n```  \n', '{"a": 1}'),
        ('{"a": 1}', '{"a": 1}'),
        ("```", "```"),  # a lone fence is not a code block
        ('```json {"a": 1}', '```json {"a": 1}'),  # opened, never closed: left as is
    ],
)
def test_code_fences_are_removed(content: str, expected: str) -> None:
    assert _unfence(content) == expected


def test_an_unclosed_fence_is_rejected_in_linear_time() -> None:
    # The regular expression this replaced took minutes on this answer (a fence, then whitespace).
    hostile = "```" + " " * 200_000 + "x"
    start = time.perf_counter()
    assert _unfence(hostile) == hostile.strip()
    assert time.perf_counter() - start < 0.5


@respx.mock
def test_rate_limits_are_waited_out() -> None:
    route = respx.post(f"{BASE}/chat/completions")
    route.side_effect = [
        httpx.Response(429, headers={"Retry-After": "7"}),
        httpx.Response(503),
        httpx.Response(200, json=_answer('{"verdict":"x"}')),
    ]
    pauses: list[float] = []
    assert _client(pauses).structured(USER, Verdict).value.verdict == "x"
    assert pauses == [7.0, 4.0]  # Retry-After honoured, then exponential


@respx.mock
def test_network_errors_are_retried() -> None:
    route = respx.post(f"{BASE}/chat/completions")
    route.side_effect = [
        httpx.ConnectTimeout("The handshake operation timed out"),
        httpx.ReadError("reset"),
        httpx.Response(200, json=_answer('{"verdict":"x"}')),
    ]
    pauses: list[float] = []
    assert _client(pauses).structured(USER, Verdict).value.verdict == "x"
    assert pauses == [2.0, 4.0]


@respx.mock
def test_errors_are_reported_once_retries_run_out() -> None:
    respx.post(f"{BASE}/chat/completions").respond(429, text="Too Many Requests")
    with pytest.raises(LLMError, match="HTTP 429"):
        _client(llm_max_http_retries=2).chat(USER)
    respx.post(f"{BASE}/chat/completions").respond(400, text="bad schema")
    with pytest.raises(LLMError, match="HTTP 400: bad schema"):
        _client().chat(USER)
    respx.get(f"{BASE}/models").mock(side_effect=httpx.ConnectError("refused"))
    with pytest.raises(LLMError, match="unreachable"):
        _client().list_models()


@respx.mock
def test_list_models() -> None:
    respx.get(f"{BASE}/models").respond(json={"data": [{"id": "a"}, {"id": "b"}]})
    assert _client().list_models() == ["a", "b"]


def test_the_settings_choose_the_backend() -> None:
    assert isinstance(chat_client(_settings()), OpenAICompatibleClient)
    assert isinstance(chat_client(Settings()), OllamaClient)
    with pytest.raises(LLMError, match="SOCA_LLM_BASE_URL"):
        chat_client(_settings(llm_base_url=None))


def test_extra_body_is_read_as_json_from_the_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SOCA_LLM_EXTRA_BODY", '{"top_p": 0.9}')
    assert Settings().llm_extra_body == {"top_p": 0.9}
