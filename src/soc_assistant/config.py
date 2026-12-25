"""Single source of configuration, read from the environment (prefix ``SOCA_``) or ``.env``."""

from __future__ import annotations

import ipaddress
import os
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal, get_args
from urllib.parse import urlsplit

from pydantic import Field, HttpUrl, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# What the wazuh executor can run (response/executor.py, lab/targets/agent/soc-response).
AutomatedKind = Literal[
    "collect_evidence", "block_ip", "isolate_host", "disable_account", "quarantine_file"
]


class Settings(BaseSettings):
    """Runtime settings. Every field can be overridden with ``SOCA_<FIELD_NAME>``."""

    model_config = SettingsConfigDict(
        env_prefix="SOCA_", env_file=".env", env_file_encoding="utf-8", extra="ignore"
    )

    # --- LLM ----------------------------------------------------------------------------
    llm_provider: Literal["ollama", "openai"] = Field(
        default="ollama",
        description="ollama: Ollama's native API at ollama_host. openai: any server speaking "
        "the OpenAI chat-completions API at llm_base_url (vLLM, NVIDIA, OpenAI, Mistral...).",
    )
    ollama_host: HttpUrl = Field(
        default=HttpUrl("http://localhost:11434"),
        description="Ollama base URL: the chat model when provider=ollama, and the embedding "
        "model in every case. Local or remote; never expose 11434 to the Internet.",
    )
    llm_base_url: HttpUrl | None = Field(
        default=None,
        description="provider=openai: the API base, e.g. https://integrate.api.nvidia.com/v1.",
    )
    llm_api_key: SecretStr | None = Field(
        default=None, description="provider=openai: bearer token. Keep it in .env, never commit."
    )
    llm_json_mode: Literal["response_format", "guided_json"] = Field(
        default="response_format",
        description="provider=openai: where the JSON Schema goes (OpenAI or vLLM/NIM style).",
    )
    llm_max_tokens: int = Field(
        default=4096, ge=64, description="provider=openai: answer length limit."
    )
    llm_max_http_retries: int = Field(
        default=5,
        ge=0,
        le=10,
        description="Retries when the model server is unreachable (both providers: 2 s, 4 s… "
        "60 s apart, about a minute with 5, six with 10) and, provider=openai, on HTTP 429 "
        "and 5xx.",
    )
    llm_extra_body: dict[str, Any] = Field(
        default={},
        description="provider=openai: extra request fields for one server, as JSON "
        '(e.g. {"chat_template_kwargs": {"enable_thinking": false}}).',
    )
    llm_model: str = "qwen3.5:35b"
    llm_think: bool | None = Field(
        default=False,
        description="Reasoning models: False asks for a direct answer (Ollama 'think': false; "
        "OpenAI 'reasoning_effort': 'none'); None sends nothing.",
    )
    llm_prompt_suffix: str = Field(
        default="/no_think",
        description="Appended to the last user message. qwen3's soft switch: together with "
        "think=False it stops the model from reasoning aloud (qwen3.5 needs think=False only; "
        "the suffix is harmless). Empty to disable.",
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
        description="Wazuh indexer API (a remote one: make tunnel-wazuh, or its private address).",
    )
    ingest_max_events: int = Field(
        default=200_000,
        ge=1_000,
        le=5_000_000,
        description="Most documents read from the indexer per run: alerts first, then archived "
        "events until the cap. Bounds memory (about 1 KB each); reaching it is reported.",
    )
    ingest_max_line_chars: int = Field(
        default=4_096,
        ge=256,
        le=65_536,
        description="Longest raw log line kept; longer ones (attacker-controlled) are cut.",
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
    trusted_sources: list[str] = Field(
        default_factory=list,
        description="Networks that are ours without being internal (administrators' public "
        "addresses, a bastion, a VPN exit): never an attacker, never sent to an external "
        "intelligence service. JSON list of addresses or networks.",
    )

    @field_validator("chat_notify")
    @classmethod
    def _mentions(cls, value: list[str]) -> list[str]:
        import re

        bad = [
            m
            for m in value
            if not re.fullmatch(r"@(?:channel|here|all|[a-z0-9][a-z0-9._-]{0,63})", m)
        ]
        if bad:
            raise ValueError(f"not a Mattermost mention (@channel, @here, @username): {bad}")
        return value

    @field_validator("trusted_sources")
    @classmethod
    def _networks(cls, value: list[str]) -> list[str]:
        for network in value:
            ipaddress.ip_network(network, strict=False)  # ValueError: refused at start-up
        return value

    @property
    def own_networks(self) -> list[str]:
        """Internal networks and trusted sources: addresses never treated as attackers."""
        return [*self.internal_networks, *self.trusted_sources]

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
    malwarebazaar_api_key: SecretStr | None = None
    intel_max_lookups: int = Field(
        default=20, ge=0, description="External lookups per run (free API quotas are small)."
    )

    # --- Knowledge & triage -------------------------------------------------------------
    knowledge_dir: Path = Field(
        default=Path("knowledge"), description="Runbooks (knowledge/runbooks/*.md)."
    )
    kb_integrity: Literal["enforce", "warn", "off"] = Field(
        default="enforce",
        description="Runbooks and past cases not matching knowledge/MANIFEST.sha256 are left "
        "out (enforce), loaded with a warning (warn) or not checked (off).",
    )
    kb_manifest_sha256: str | None = Field(
        default=None,
        description="SHA-256 of MANIFEST.sha256 itself, pinned outside the repository: "
        "a rewritten manifest is then rejected too.",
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
    triage_investigate: bool = Field(
        default=True,
        description="Before the plan, let the model run read-only lookups on the incident's "
        "entities (events elsewhere, logins, intelligence).",
    )
    investigation_max_calls: int = Field(
        default=4, ge=0, le=10, description="Read-only lookups per incident."
    )
    approval_timeout_min: int = Field(
        default=60,
        ge=1,
        description="Minutes an analyst has to answer a checkpoint; a late answer is a rejection.",
    )
    review_max_investigations: int = Field(
        default=2,
        ge=0,
        le=5,
        description="Investigation rounds per proposed action; one more and it is rejected.",
    )
    triage_dismiss_max_severity: Literal["low", "medium", "high", "critical"] = Field(
        default="medium",
        description="Highest rule-based severity the LLM may dismiss as a false positive. Above "
        "it, 'false_positive' becomes 'undetermined' for an analyst to confirm: text planted "
        "in a log must not be able to close a serious incident.",
    )

    llm_pseudonymise: Literal["auto", "on", "off"] = Field(
        default="auto",
        description="Replace accounts, e-mails, internal addresses and secrets by tokens before "
        "a prompt leaves the machine. auto: on for SOCA_LLM_PROVIDER=openai (hosted), off for "
        "the local Ollama.",
    )
    response_protected_targets: list[str] = Field(
        default_factory=list,
        description="Hosts, addresses or accounts no proposed step may act on (the SIEM, a "
        "jump host, the analysts' own machines), as values or kind:value. JSON list.",
    )
    chat_url: HttpUrl = Field(
        default=HttpUrl("http://localhost:8065"),
        description="The Mattermost war room (make chat-up).",
    )
    chat_token: SecretStr | None = Field(
        default=None, description="The bot's access token (MM_BOT_TOKEN of lab/mattermost/.env)."
    )
    chat_team: str = "soc"
    chat_channel: str = Field(default="soc-incidents", description="One thread per incident.")
    chat_leads_channel: str = Field(
        default="soc-leads",
        description="Private channel whose members may give a two-person action its 2nd approval.",
    )
    chat_notify: list[str] = Field(
        default_factory=lambda: ["@channel"],
        description="Who a new incident at or above SOCA_CHAT_NOTIFY_MIN_SEVERITY mentions, so "
        "that Mattermost notifies them (e-mail, phone) when they are away: @channel, @here or "
        "@usernames; [] for none. The mention says only an id and a severity.",
    )
    chat_notify_min_severity: Literal["low", "medium", "high", "critical"] = "high"
    chat_action_key: SecretStr | None = Field(
        default=None,
        description="Signs the war room's buttons (Mattermost does not): SOC_ACTION_KEY of "
        "lab/mattermost/.env. At least 16 characters.",
    )
    chat_max_questions: int = Field(
        default=20, ge=0, description="Questions the bot answers per incident in the thread."
    )
    chat_question_max_chars: int = Field(default=500, ge=20, le=4000)
    nis2_entity: bool = Field(
        default=False,
        description="The organisation is an essential or important entity under NIS2: its "
        "significant incidents start the NIS2 clocks.",
    )
    chat_tick_s: int = Field(
        default=60, ge=5, description="How often chat serve checks the regulatory clocks."
    )
    chat_listen: str = Field(
        default="172.31.0.1",
        description="Where the callback server listens: the war-room network's gateway only.",
    )
    chat_port: int = Field(default=8090, ge=1, le=65535)
    chat_callback_url: str = Field(
        default="http://soc-assistant:8090",
        description="The callback server as Mattermost reaches it.",
    )
    chat_tls_cert: Path | None = Field(
        default=None,
        description="Certificate chat serve presents (PEM, with its chain): Mattermost then "
        "calls it over HTTPS. Unset: plain HTTP, or a TLS proxy in front.",
    )
    chat_tls_key: Path | None = Field(
        default=None,
        description="The certificate's private key (PEM), readable by the service account only.",
    )
    chat_mattermost_address: str = Field(
        default="172.31.0.10",
        description="The only address the callback server accepts calls from.",
    )
    response_executor: Literal["dry_run", "wazuh"] = Field(
        default="dry_run",
        description="What runs approved actions: a dry run that only says what it would do, or "
        "Wazuh active response on the incident's agents (soc-response; see docs/response.md).",
    )
    response_automated_kinds: list[AutomatedKind] = Field(
        default_factory=lambda: list(get_args(AutomatedKind)),
        description="With the wazuh executor: the kinds it runs once approved; the others are "
        "approved but left to do by hand. JSON list.",
    )
    wazuh_api_url: HttpUrl = Field(
        default=HttpUrl("https://localhost:55000"),
        description="Wazuh manager API, reached through the SSH tunnel (make tunnel-wazuh).",
    )
    wazuh_api_user: str = "soc-assistant"
    wazuh_api_password: SecretStr | None = None
    wazuh_api_cert: Path | None = Field(
        default=None,
        description="The API's self-signed certificate, pinned (make wazuh-api-cert). Required.",
    )
    response_verify_timeout_s: float = Field(
        default=90.0,
        gt=0,
        description="How long the executor waits for the agent's confirmation alert.",
    )
    response_two_person_targets: list[str] = Field(
        default_factory=list,
        description="Crown jewels: any change on these hosts, addresses or accounts needs two "
        "different approvers. JSON list, values or kind:value.",
    )

    # --- Continuous mode (socassist watch) -------------------------------------------------
    watch_interval_s: float = Field(
        default=60.0, ge=5, description="Seconds between two reads of the indexer."
    )
    watch_overlap_s: float = Field(
        default=120.0,
        ge=0,
        description="Each read starts this long before the previous one ended: documents "
        "indexed late are not missed (duplicates are dropped by event id).",
    )
    watch_min_severity: Literal["low", "medium", "high", "critical"] = Field(
        default="medium",
        description="Incidents below this severity get no triage and no thread of their own: "
        "they are counted in the host's background-noise thread.",
    )
    watch_max_triages_per_hour: int = Field(
        default=6,
        ge=0,
        description="Model triages per hour at most; the rest waits, most severe first.",
    )
    watch_digest_min: float = Field(
        default=60.0,
        gt=0,
        description="Minutes between two summaries in a host's background-noise thread.",
    )

    context_file: Path | None = Field(
        default=None,
        description="Organisation context (ADR 0013): known hosts, accounts and routine "
        "activity, reviewed and sealed with `socassist context seal`. Unset: no context. "
        "Checked like the knowledge base (SOCA_KB_INTEGRITY): changed or unsealed, not used.",
    )
    context_sha256: str | None = Field(
        default=None,
        pattern=r"^[0-9a-fA-F]{64}$",
        description="Pin the context file's SHA-256 here, outside the repository: it then "
        "replaces the seal file next to it.",
    )

    eval_watts: float = Field(
        default=0.0,
        ge=0,
        description="The model server's measured power draw, for the evaluation's energy "
        "estimate (seconds of model time x watts). 0 leaves the estimate out.",
    )

    audit_key: SecretStr | None = Field(
        default=None,
        description="Key for the audit log's HMAC chain, kept outside the repository and the "
        "data directory: without it, a rewritten log cannot be made to verify.",
    )
    retention_days: int | None = Field(
        default=None,
        ge=1,
        description="Days socassist keeps an incident after its last activity (case, report, "
        "session, snapshot, thread mapping), then socassist purge deletes them. Required in "
        "production: personal data needs a retention period.",
    )
    audit_retention_days: int | None = Field(
        default=None,
        ge=1,
        description="Days the audit log keeps an entry; older ones give way to a signed anchor. "
        "Unset: kept. Often longer than SOCA_RETENTION_DAYS: it is the evidence.",
    )
    mode: Literal["lab", "production"] = Field(
        default="lab",
        description="production: commands refuse to start until the deployment is fit for real "
        "data (audit key, least-privilege SIEM account, data private to the service, model local "
        "or pseudonymised), and who decides is the operating-system account, never --by.",
    )

    @model_validator(mode="after")
    def _tls_pair(self) -> Settings:
        if (self.chat_tls_cert is None) != (self.chat_tls_key is None):
            raise ValueError("SOCA_CHAT_TLS_CERT and SOCA_CHAT_TLS_KEY go together: set both")
        if self.chat_tls_cert is not None and not self.chat_callback_url.startswith("https://"):
            raise ValueError(
                "chat serve has a certificate: SOCA_CHAT_CALLBACK_URL must start with https://"
            )
        return self

    def production_problems(self) -> list[str]:
        """What stops this deployment from handling real data; [] when it is fit."""
        problems = []
        key = self.audit_key.get_secret_value() if self.audit_key else ""
        if len(key) < 32:
            problems.append(
                "SOCA_AUDIT_KEY is not set, or shorter than 32 characters: without it, someone "
                "who can write the audit log can rewrite it unnoticed (openssl rand -hex 32, kept "
                "outside the data directory)"
            )
        if self.wazuh_indexer_user == "admin":
            problems.append(
                "SOCA_WAZUH_INDEXER_USER is admin: read with an account allowed to read the two "
                "event indices only (make wazuh-reader)"
            )
        if self.llm_provider == "openai" and not self.pseudonymising:
            host = (self.llm_base_url.host if self.llm_base_url else None) or ""
            if not _local(host):
                problems.append(
                    f"the model at {host or 'an unset SOCA_LLM_BASE_URL'} is not on this "
                    "network and SOCA_LLM_PSEUDONYMISE is off: real accounts and addresses would "
                    "leave. Use a local model, or SOCA_LLM_PSEUDONYMISE=on"
                )
        if self.retention_days is None:
            problems.append(
                "SOCA_RETENTION_DAYS is not set: the data directory names people, it needs a "
                "retention period (then run socassist purge daily: deploy/systemd)"
            )
        problems += self._cleartext_problems()
        if self.data_dir.exists() and self.data_dir.stat().st_mode & 0o007:
            problems.append(
                f"{self.data_dir} is open to every user of the machine: chmod o-rwx (it holds "
                "the audit log, cases and reports)"
            )
        return problems

    def _cleartext_problems(self) -> list[str]:
        """Secrets and decisions must not cross the network in clear (loopback excepted)."""
        problems = []
        if str(self.wazuh_indexer_url).startswith("http://") and not _loopback(
            self.wazuh_indexer_url.host or ""
        ):
            problems.append(
                "SOCA_WAZUH_INDEXER_URL is http://: the indexer's password and the events "
                "would cross the network in clear"
            )
        if self.chat_token is None:
            return problems  # no war room configured
        if str(self.chat_url).startswith("http://") and not _loopback(self.chat_url.host or ""):
            problems.append(
                "SOCA_CHAT_URL is http://: the bot's token would cross the network in clear; "
                "use Mattermost's https:// address"
            )
        callback = urlsplit(self.chat_callback_url)
        if callback.scheme != "https" and not _loopback(callback.hostname or ""):
            problems.append(
                "SOCA_CHAT_CALLBACK_URL is http://: Mattermost's calls (who decided what, the "
                "analysts' questions) would cross the network in clear; set SOCA_CHAT_TLS_CERT "
                "and SOCA_CHAT_TLS_KEY, or put a TLS proxy in front of chat serve"
            )
        key = self.chat_tls_key
        if key is not None and key.exists() and key.stat().st_mode & 0o077:
            problems.append(
                f"{key} is readable by other accounts: chmod 600 (or 640 root:socassist)"
            )
        return problems

    @property
    def audit_path(self) -> Path:
        return self.data_dir / "audit.jsonl"

    @property
    def pseudonymising(self) -> bool:
        if self.llm_pseudonymise == "auto":
            return self.llm_provider == "openai"
        return self.llm_pseudonymise == "on"

    def secret_values(self) -> list[str]:
        """Every secret this deployment holds, so that none can leak into a triage."""
        return [
            v.get_secret_value()
            for v in (
                self.llm_api_key,
                self.wazuh_indexer_password,
                self.wazuh_api_password,
                self.chat_token,
                self.chat_action_key,
                self.virustotal_api_key,
                self.abuseipdb_api_key,
                self.malwarebazaar_api_key,
                self.audit_key,
            )
            if v is not None
        ]

    # --- Logging --------------------------------------------------------------------
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    log_format: Literal["text", "json"] = Field(
        default="text",
        description="text for a terminal; json, one object per line, for the journal and a SIEM.",
    )


def _loopback(host: str) -> bool:
    """This machine only: traffic that never reaches a network."""
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def _local(host: str) -> bool:
    """A literal loopback or private address, or localhost: the model stays on our network."""
    if host == "localhost":
        return True
    try:
        address = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False  # a name: it may resolve anywhere
    return address.is_loopback or address.is_private


def home() -> Path:
    """The deployment directory: ``SOCA_HOME``, or the current directory.

    Its ``.env`` is read and the relative paths (``.data``, ``knowledge``, certificates) are
    resolved against it, so ``socassist`` works from any terminal once ``SOCA_HOME`` is set.
    """
    return Path(os.environ.get("SOCA_HOME") or Path.cwd()).expanduser().resolve()


def _anchored(path: Path | None, base: Path) -> Path | None:
    if path is None or path.is_absolute():
        return path
    return base / path


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return the process-wide settings (cached)."""
    base = home()
    # The tests switch the .env file off (env_file=None): keep it off.
    env_file = base / ".env" if Settings.model_config.get("env_file") else None
    settings = Settings(_env_file=env_file)
    update: dict[str, Any] = {
        field: _anchored(getattr(settings, field), base)
        for field in ("data_dir", "knowledge_dir", "wazuh_ca_cert", "wazuh_api_cert")
    }
    update["intel_feeds"] = [_anchored(p, base) for p in settings.intel_feeds]
    return settings.model_copy(update=update)


def locate(path: Path) -> Path:
    """A path typed on the command line: as given if it exists, else under ``SOCA_HOME``."""
    if path.is_absolute() or path.exists():
        return path
    return home() / path
