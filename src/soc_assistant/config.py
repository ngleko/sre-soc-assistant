"""Single source of configuration, read from the environment (prefix ``SOCA_``) or ``.env``."""

from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import Field, HttpUrl
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings. Every field can be overridden with ``SOCA_<FIELD_NAME>``."""

    model_config = SettingsConfigDict(
        env_prefix="SOCA_", env_file=".env", env_file_encoding="utf-8", extra="ignore"
    )

    # --- LLM (Ollama) ---------------------------------------------------------------
    ollama_host: HttpUrl = Field(
        default=HttpUrl("http://localhost:11434"),
        description="Ollama base URL. Reach the VM through an SSH tunnel, never expose 11434.",
    )
    llm_model: str = "qwen2.5:7b"
    embed_model: str = "bge-m3"
    num_ctx: int = Field(
        default=8192,
        ge=2048,
        description="Context window. Ollama silently truncates prompts longer than this.",
    )
    temperature: float = Field(default=0.0, ge=0.0, le=2.0)
    seed: int = 42
    keep_alive: str = "30m"
    request_timeout_s: float = Field(default=900.0, gt=0, description="CPU inference is slow.")
    structured_max_retries: int = Field(default=1, ge=0, le=3)

    # --- Logging --------------------------------------------------------------------
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return the process-wide settings (cached)."""
    return Settings()
