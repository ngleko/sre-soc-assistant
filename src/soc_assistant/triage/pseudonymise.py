"""Pseudonymisation: personal data and secrets leave the machine only as tokens.

Before a prompt is sent to the model, values that identify people or open doors are replaced by
tokens, and the tokens in the answer are turned back into the real values before anything else
reads it (grounding, guardrails, the analyst). The mapping (the vault) lives in memory for one
call and is never sent anywhere.

* secrets (keys, tokens, ``password=…``) -> ``SECRET_1``: never needed to explain an incident,
  and they come back as ``[REDACTED]``, not as the value;
* e-mail addresses -> ``EMAIL_1``: personal data;
* accounts of the incident (``user:`` entities) -> ``USER_1``: usually a person or a team;
* addresses inside ``SOCA_INTERNAL_NETWORKS`` -> ``INTERNAL_IP_1``: the organisation's own
  network plan.

Left in clear, on purpose: the attacker's indicators (external addresses, domains, hashes, file
paths), which are not personal data and are what the model reasons about (a domain named
``xmr-mining`` says cryptomining); system accounts (``root``, ``www-data``...), whose name is
the meaning; and host names, which name the organisation's machines (an option for later).

On by default for hosted models (``SOCA_LLM_PROVIDER=openai``), off for the local Ollama, where
nothing leaves the lab anyway (``SOCA_LLM_PSEUDONYMISE``).
"""

from __future__ import annotations

import ipaddress
import re
from collections import Counter
from collections.abc import Sequence
from typing import Any, TypeVar

from pydantic import BaseModel

from soc_assistant.triage.guardrails import REDACTED, secret_spans

T = TypeVar("T")

SYSTEM_ACCOUNTS = frozenset(
    {
        "root",
        "www-data",
        "nobody",
        "daemon",
        "nginx",
        "apache",
        "mysql",
        "postgres",
        "sshd",
        "systemd-network",
        "syslog",
    }
)
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b")
_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_USER_ENTITY = re.compile(r"\buser:([^\s,;]+)")
_TOKEN = re.compile(r"\b(SECRET|EMAIL|USER|INTERNAL_IP)_(\d+)\b", re.IGNORECASE)


class Vault:
    """The value ↔ token mapping for one prompt. Learns as it replaces; never leaves memory."""

    def __init__(self, internal_networks: Sequence[str]) -> None:
        self._internal = [ipaddress.ip_network(n, strict=False) for n in internal_networks]
        self._token: dict[str, str] = {}  # value -> token
        self._value: dict[str, str] = {}  # token -> value shown after the answer
        self._users: list[str] = []

    # ------------------------------------------------------------------ learning
    def _token_for(self, kind: str, value: str, shown: str | None = None) -> str:
        if value not in self._token:
            number = sum(t.startswith(f"{kind}_") for t in self._value) + 1
            token = f"{kind}_{number}"
            self._token[value] = token
            self._value[token] = value if shown is None else shown
        return self._token[value]

    def learn_users(self, text: str) -> Vault:
        """Accounts named by the incident's entity list (``user:deploy``)."""
        for name in _USER_ENTITY.findall(text):
            if name.lower() not in SYSTEM_ACCOUNTS and name not in self._users:
                self._users.append(name)
        return self

    def _internal_ip(self, text: str) -> bool:
        try:
            address = ipaddress.ip_address(text)
        except ValueError:
            return False
        return any(address in net for net in self._internal)

    # ------------------------------------------------------------------ both ways
    def pseudonymise(self, text: str) -> str:
        for start, end in reversed(secret_spans(text)):
            text = text[:start] + self._token_for("SECRET", text[start:end], REDACTED) + text[end:]
        text = _EMAIL.sub(lambda m: self._token_for("EMAIL", m[0]), text)
        text = _IPV4.sub(
            lambda m: self._token_for("INTERNAL_IP", m[0]) if self._internal_ip(m[0]) else m[0],
            text,
        )
        for name in sorted(self._users, key=len, reverse=True):  # longest first: deploy-ci, deploy
            pattern = re.compile(rf"(?<![\w-]){re.escape(name)}(?![\w-])")
            text = (
                pattern.sub(self._token_for("USER", name), text) if pattern.search(text) else text
            )
        return text

    def reidentify(self, value: T) -> T:
        """``value`` (text, list, dict or model) with every known token turned back."""

        def back(match: re.Match[str]) -> str:
            return self._value.get(f"{match[1].upper()}_{match[2]}", match[0])

        def walk(item: Any) -> Any:
            if isinstance(item, str):
                return _TOKEN.sub(back, item)
            if isinstance(item, list):
                return [walk(i) for i in item]
            if isinstance(item, dict):
                return {k: walk(v) for k, v in item.items()}
            if isinstance(item, BaseModel):
                return type(item).model_validate(walk(item.model_dump()))
            return item

        return walk(value)  # type: ignore[no-any-return]

    @property
    def counts(self) -> Counter[str]:
        return Counter(token.rsplit("_", 1)[0] for token in self._value)

    @property
    def values(self) -> dict[str, str]:
        """token -> original value (secrets included): for this process only, never logged."""
        return {t: v for v, t in self._token.items()}
