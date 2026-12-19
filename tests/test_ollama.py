from __future__ import annotations

import json

import httpx
import pytest
import respx
from pydantic import BaseModel, Field

from soc_assistant.config import Settings
from soc_assistant.llm import ChatMessage, LLMError, OllamaClient, StructuredOutputError

BASE = "http://ollama.test"


class Verdict(BaseModel):
    verdict: str
    confidence: float = Field(ge=0, le=1)


def _reply(content: str, prompt_tokens: int = 100) -> dict[str, object]:
    return {
        "model": "qwen3:30b-a3b",
        "message": {"role": "assistant", "content": content},
        "prompt_eval_count": prompt_tokens,
        "eval_count": 20,
        "total_duration": 3_000_000_000,
        "eval_duration": 2_000_000_000,
    }


@pytest.fixture
def client() -> OllamaClient:
    settings = Settings(ollama_host=BASE, num_ctx=4096, structured_max_retries=1)
    return OllamaClient(settings, http=httpx.Client(base_url=BASE), sleep=lambda _s: None)


USER = [ChatMessage(role="user", content="classify")]


@respx.mock
def test_chat_sends_schema_and_context_window(client: OllamaClient) -> None:
    route = respx.post(f"{BASE}/api/chat").respond(
        json=_reply('{"verdict":"benign","confidence":0.2}')
    )
    client.chat(USER, json_schema=Verdict.model_json_schema())
    sent = route.calls.last.request.read()
    assert b'"num_ctx":4096' in sent
    assert b'"format":{' in sent
    assert b'"stream":false' in sent


@respx.mock
def test_chat_disables_thinking_on_the_last_user_message(client: OllamaClient) -> None:
    route = respx.post(f"{BASE}/api/chat").respond(json=_reply("ok"))
    messages = [
        ChatMessage(role="system", content="rules"),
        ChatMessage(role="user", content="classify  "),
    ]
    client.chat(messages)
    sent = json.loads(route.calls.last.request.read())
    assert sent["think"] is False
    assert sent["messages"][0]["content"] == "rules"
    assert sent["messages"][1]["content"] == "classify\n\n/no_think"
    assert messages[1].content == "classify  "  # the caller's history is untouched


@respx.mock
def test_thinking_switches_can_be_turned_off() -> None:
    settings = Settings(ollama_host=BASE, llm_think=None, llm_prompt_suffix="")
    route = respx.post(f"{BASE}/api/chat").respond(json=_reply("ok"))
    OllamaClient(settings, http=httpx.Client(base_url=BASE)).chat(USER)
    sent = json.loads(route.calls.last.request.read())
    assert "think" not in sent
    assert sent["messages"][0]["content"] == "classify"


@respx.mock
def test_structured_success_reports_usage(client: OllamaClient) -> None:
    respx.post(f"{BASE}/api/chat").respond(json=_reply('{"verdict":"malicious","confidence":0.9}'))
    result = client.structured(USER, Verdict)
    assert result.value == Verdict(verdict="malicious", confidence=0.9)
    assert result.attempts == 1
    assert result.usage.prompt_tokens == 100
    assert result.usage.total_s == pytest.approx(3.0)
    assert not result.usage.context_truncated


@respx.mock
def test_structured_retries_with_validation_feedback(client: OllamaClient) -> None:
    route = respx.post(f"{BASE}/api/chat").mock(
        side_effect=[
            httpx.Response(200, json=_reply('{"verdict":"malicious","confidence":7}')),
            httpx.Response(200, json=_reply('{"verdict":"malicious","confidence":0.7}')),
        ]
    )
    result = client.structured(USER, Verdict)
    assert result.attempts == 2
    assert result.value.confidence == 0.7
    assert result.usage.prompt_tokens == 200
    retry_body = route.calls[1].request.read().decode()
    assert "rejected by the validator" in retry_body
    assert "confidence" in retry_body


@respx.mock
def test_structured_gives_up_after_retries(client: OllamaClient) -> None:
    respx.post(f"{BASE}/api/chat").respond(json=_reply("not json"))
    with pytest.raises(StructuredOutputError) as err:
        client.structured(USER, Verdict)
    assert err.value.attempts == ["not json", "not json"]


@respx.mock
def test_truncation_is_detected(client: OllamaClient, caplog: pytest.LogCaptureFixture) -> None:
    respx.post(f"{BASE}/api/chat").respond(json=_reply("{}", prompt_tokens=4096))
    response = client.chat(USER)
    assert response.usage.context_truncated
    assert "truncated" in caplog.text


@respx.mock
def test_a_network_blip_is_retried_then_the_answer_kept() -> None:
    waits: list[float] = []
    settings = Settings(ollama_host=BASE, llm_max_http_retries=3)
    client = OllamaClient(settings, http=httpx.Client(base_url=BASE), sleep=waits.append)
    respx.post(f"{BASE}/api/chat").mock(
        side_effect=[
            httpx.ReadError("Connection reset by peer"),
            httpx.ConnectError("Network is unreachable"),
            httpx.Response(200, json=_reply("ok")),
        ]
    )
    assert client.chat(USER).content == "ok"
    assert waits == [2.0, 4.0]


@respx.mock
def test_unreachable_server_raises_llm_error(client: OllamaClient) -> None:
    respx.post(f"{BASE}/api/chat").mock(side_effect=httpx.ConnectError("refused"))
    with pytest.raises(LLMError, match="unreachable"):
        client.chat(USER)


@respx.mock
def test_embed_checks_batch_size(client: OllamaClient) -> None:
    respx.post(f"{BASE}/api/embed").respond(json={"embeddings": [[0.1, 0.2]]})
    assert client.embed(["a"]) == [[0.1, 0.2]]
    with pytest.raises(LLMError, match="Expected 2"):
        client.embed(["a", "b"])


def test_model_connections_detect_a_vanished_server_and_keep_the_proxy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """TCP keepalive ends a call on a dead connection in ~2 min instead of the 15-min timeout;
    giving httpx a transport must not lose HTTPS_PROXY / NO_PROXY (hosted model behind a proxy)."""
    import socket

    from soc_assistant.llm.ollama import keepalive_transport

    for name in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy"):
        monkeypatch.delenv(name, raising=False)
    direct = keepalive_transport("http://models.internal.example:11434")
    assert type(direct._pool).__name__ == "ConnectionPool"
    assert (socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1) in direct._pool._socket_options

    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.corp.example:3128")
    monkeypatch.setenv("NO_PROXY", "models.internal.example")
    proxied = keepalive_transport("https://api.models.example/v1")
    assert type(proxied._pool).__name__ == "HTTPProxy"
    assert (socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1) in proxied._pool._socket_options
    bypassed = keepalive_transport("https://models.internal.example/v1")
    assert type(bypassed._pool).__name__ == "ConnectionPool"
