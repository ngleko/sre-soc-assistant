"""LLM access layer: Ollama's native API or any OpenAI-compatible server, chosen in settings."""

from soc_assistant.config import Settings
from soc_assistant.llm.ollama import (
    ChatClient,
    ChatMessage,
    LLMError,
    LLMResponse,
    LLMUsage,
    OllamaClient,
    StructuredOutputError,
    StructuredResult,
)
from soc_assistant.llm.openai_compat import OpenAICompatibleClient


def chat_client(settings: Settings) -> ChatClient:
    """The chat backend the settings name. Embeddings always come from Ollama."""
    if settings.llm_provider == "openai":
        return OpenAICompatibleClient(settings)
    return OllamaClient(settings)


__all__ = [
    "ChatClient",
    "ChatMessage",
    "LLMError",
    "LLMResponse",
    "LLMUsage",
    "OllamaClient",
    "OpenAICompatibleClient",
    "StructuredOutputError",
    "StructuredResult",
    "chat_client",
]
