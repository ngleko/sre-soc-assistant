"""Single source of configuration, read from the environment (prefix ``SOCA_``) or ``.env``."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, HttpUrl, SecretStr, field_validator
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
    llm_model: str = "qwen3:30b-a3b"
    llm_think: bool | None = Field(
        default=False,
        description="Ollama 'think' flag for reasoning models (qwen3). False keeps answers "
        "direct; None leaves the field out for models without a thinking mode.",
    )
    llm_prompt_suffix: str = Field(
        default="/no_think",
        description="Appended to the last user message. qwen3's soft switch: together with "
        "think=False it stops the model from reasoning aloud. Empty to disable.",
    )

    @field_validator("llm_think", mode="before")
    @classmethod
    def _think_unset(cls, value: object) -> object:
        """``SOCA_LLM_THINK=`` (or ``null``/``none``) leaves the flag out of the request."""
        if isinstance(value, str) and value.strip().lower() in {"", "null", "none"}:
            return None
        return value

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

    # --- SIEM (Wazuh indexer) ----------------------------------------------------------
    wazuh_indexer_url: HttpUrl = Field(
        default=HttpUrl("https://localhost:9200"),
        description="Wazuh indexer API. Reach the VM through an SSH tunnel (make tunnel-wazuh).",
    )
    wazuh_indexer_user: str = "admin"
    wazuh_indexer_password: SecretStr | None = None
    wazuh_ca_cert: Path | None = Field(
        default=None, description="CA bundle of the indexer; takes precedence over verify_tls."
    )
    wazuh_verify_tls: bool = True
    wazuh_tls_server_name: str | None = Field(
        default=None,
        description="Name the indexer certificate is issued to, when reached through a tunnel "
        "(the lab certificate says wazuh.indexer, the tunnel says localhost).",
    )

    # --- Detection & correlation -------------------------------------------------------
    internal_networks: list[str] = Field(
        default=["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "::1/128"],
        description="Addresses inside these networks are ours: never treated as attackers.",
    )
    min_alert_level: int = Field(
        default=3, ge=0, le=15, description="Wazuh alerts below this level are not signals."
    )
    entity_window_h: float = Field(
        default=24.0, gt=0, description="Signals sharing an IP, account, domain or hash link."
    )
    host_gap_min: float = Field(
        default=15.0, ge=0, description="Signals on one host closer than this link (0: never)."
    )

    honeytoken_users: list[str] = Field(
        default=["svc-backup"],
        description="Decoy accounts that exist nowhere: any use is a high-confidence signal.",
    )
    honeytoken_files: list[str] = Field(
        default=[".backup.env"],
        description="Decoy file names: reading or changing one is a high-confidence signal.",
    )

    # --- Threat intelligence -----------------------------------------------------------
    intel_feeds: list[Path] = Field(
        default=[], description="Local CSV feeds (indicator,kind,verdict,source,description)."
    )
    virustotal_api_key: SecretStr | None = None
    abuseipdb_api_key: SecretStr | None = None
    intel_max_lookups: int = Field(
        default=20, ge=0, description="External lookups per run (free API quotas are small)."
    )

    # --- Knowledge & triage -------------------------------------------------------------
    knowledge_dir: Path = Field(
        default=Path("knowledge"), description="Runbooks (knowledge/runbooks/*.md)."
    )
    data_dir: Path = Field(
        default=Path(".data"), description="Local state: embedding cache, case memory."
    )
    retrieval_k: int = Field(default=6, ge=1, le=20, description="Runbook chunks per plan.")
    attack_candidates: int = Field(
        default=12, ge=1, le=40, description="Techniques offered to the LLM for mapping."
    )
    similar_cases: int = Field(
        default=2, ge=0, le=5, description="Resolved past cases offered to the plan."
    )
    triage_verify_techniques: bool = Field(
        default=True, description="Check each technique the LLM adds with a second, short call."
    )
    triage_offer_rule_variants: bool = Field(
        default=False,
        description="Also offer the LLM other sub-techniques (and the parent) of techniques the "
        "rules already found. Off: in the evaluations those variants were almost always wrong "
        "(T1560.002 next to T1560.001, T1053.007 next to T1053.003).",
    )
    triage_dismiss_max_severity: Literal["low", "medium", "high", "critical"] = Field(
        default="medium",
        description="Highest rule-based severity the LLM may dismiss as a false positive. Above "
        "it, 'false_positive' becomes 'undetermined' for an analyst to confirm: text planted "
        "in a log must not be able to close a serious incident.",
    )

    # --- Logging --------------------------------------------------------------------
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return the process-wide settings (cached)."""
    return Settings()
