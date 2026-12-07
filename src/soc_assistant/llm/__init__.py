"""LLM access layer (local models served by Ollama)."""

from soc_assistant.llm.ollama import (
    ChatMessage,
    LLMError,
    LLMResponse,
    LLMUsage,
    OllamaClient,
    StructuredOutputError,
    StructuredResult,
)

__all__ = [
    "ChatMessage",
    "LLMError",
    "LLMResponse",
    "LLMUsage",
    "OllamaClient",
    "StructuredOutputError",
    "StructuredResult",
]
