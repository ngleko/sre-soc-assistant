"""End-to-end tests against a real Ollama server (``make test-live``).

Skipped automatically when the server is unreachable, so they never break CI.
"""

from __future__ import annotations

import math
from typing import Literal

import pytest
from pydantic import BaseModel, Field

from soc_assistant.config import Settings
from soc_assistant.llm import ChatMessage, LLMError, OllamaClient

pytestmark = pytest.mark.live


@pytest.fixture(scope="module")
def live_client() -> OllamaClient:
    client = OllamaClient(Settings())
    try:
        client.list_models()
    except LLMError as exc:
        pytest.skip(f"Ollama not reachable ({exc}); open the tunnel with `make tunnel`")
    return client


class Verdict(BaseModel):
    verdict: Literal["malicious", "benign"]
    confidence: float = Field(ge=0, le=1)


def _cosine(a: list[float], b: list[float]) -> float:
    dot = sum(x * y for x, y in zip(a, b, strict=True))
    return dot / (math.sqrt(sum(x * x for x in a)) * math.sqrt(sum(y * y for y in b)))


def test_configured_models_are_pulled(live_client: OllamaClient) -> None:
    models = live_client.list_models()
    for name in (live_client.settings.llm_model, live_client.settings.embed_model):
        assert name in models or f"{name}:latest" in models


def test_structured_output_is_valid(live_client: OllamaClient) -> None:
    result = live_client.structured(
        [
            ChatMessage(
                role="user",
                content="300 'Failed password for root' lines from one IP in 60 s. Malicious?",
            )
        ],
        Verdict,
    )
    assert result.value.verdict == "malicious"
    assert 0 <= result.value.confidence <= 1
    assert not result.usage.context_truncated


def test_embeddings_are_multilingual(live_client: OllamaClient) -> None:
    en, fr, other = live_client.embed(
        [
            "SSH brute-force attack against the root account",
            "Attaque par force brute SSH sur le compte root",
            "Quarterly marketing budget review meeting",
        ]
    )
    assert len(en) == 1024
    assert _cosine(en, fr) > _cosine(en, other)
