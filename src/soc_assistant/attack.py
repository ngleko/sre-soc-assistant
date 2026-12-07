"""MITRE ATT&CK Enterprise catalogue: validate technique ids and derive their tactics.

Technique ids come from Wazuh rules, from our detectors and, later, from the LLM. None of them
is trusted: every id is checked against the official dataset shipped with the package
(``data/attack-enterprise.json``, rebuilt by ``scripts/update-attack.py``). Tactics are always
taken from the catalogue, never from the source, because sources lag behind ATT&CK releases:
Wazuh 4.14 still labels alerts "Defense Evasion", a tactic ATT&CK v20 split into "Stealth" and
"Defense Impairment".
"""

from __future__ import annotations

import json
import re
from enum import StrEnum
from functools import lru_cache
from importlib import resources
from typing import Any

from pydantic import BaseModel, ConfigDict

_ID = re.compile(r"^T\d{4}(?:\.\d{3})?$")


class TechniqueStatus(StrEnum):
    VALID = "valid"
    REVOKED = "revoked"  # replaced by another technique (see ``replaced_by``)
    DEPRECATED = "deprecated"  # withdrawn, no replacement
    UNKNOWN = "unknown"  # not in ATT&CK, or malformed: possibly invented


class TechniqueCheck(BaseModel):
    model_config = ConfigDict(frozen=True)

    id: str
    status: TechniqueStatus
    name: str | None = None
    tactics: tuple[str, ...] = ()
    replaced_by: str | None = None

    @property
    def effective_id(self) -> str | None:
        """The id to use: itself if valid, its replacement if revoked, otherwise none."""
        if self.status is TechniqueStatus.VALID:
            return self.id
        if self.status is TechniqueStatus.REVOKED:
            return self.replaced_by
        return None


class AttackCatalogue:
    """Read-only view of one ATT&CK Enterprise release."""

    def __init__(self, data: dict[str, Any]) -> None:
        self.version: str = data["version"]
        self.tactics: tuple[str, ...] = tuple(data["tactics"])  # kill-chain order
        self._techniques: dict[str, dict[str, Any]] = data["techniques"]

    def __len__(self) -> int:
        return len(self._techniques)

    def check(self, technique_id: str) -> TechniqueCheck:
        tid = technique_id.strip().upper()
        entry = self._techniques.get(tid) if _ID.match(tid) else None
        if entry is None:
            return TechniqueCheck(id=tid, status=TechniqueStatus.UNKNOWN)
        status = TechniqueStatus.VALID
        replaced_by = entry.get("replaced_by")
        if entry.get("revoked"):
            status = TechniqueStatus.REVOKED
        elif entry.get("deprecated"):
            status = TechniqueStatus.DEPRECATED
        tactics = tuple(entry.get("tactics", ()))
        if replaced_by and replaced_by in self._techniques:
            tactics = tuple(self._techniques[replaced_by].get("tactics", ()))
        return TechniqueCheck(
            id=tid, status=status, name=entry["name"], tactics=tactics, replaced_by=replaced_by
        )

    def name(self, technique_id: str) -> str | None:
        return self.check(technique_id).name

    def normalise(self, ids: tuple[str, ...] | list[str]) -> tuple[tuple[str, ...], list[str]]:
        """Valid ids (revoked ones replaced), de-duplicated, plus a note for each change."""
        kept: dict[str, None] = {}
        notes: list[str] = []
        for raw in ids:
            check = self.check(raw)
            effective = check.effective_id
            if check.status is TechniqueStatus.REVOKED:
                notes.append(f"{check.id} is revoked, replaced by {effective}")
            elif check.status is not TechniqueStatus.VALID:
                notes.append(f"{check.id} dropped: {check.status.value} in ATT&CK {self.version}")
            if effective:
                kept[effective] = None
        return tuple(kept), notes

    def tactics_of(self, ids: tuple[str, ...] | list[str]) -> tuple[str, ...]:
        """Tactics of the given techniques, in kill-chain order."""
        found = {t for tid in ids for t in self.check(tid).tactics}
        return tuple(t for t in self.tactics if t in found)


@lru_cache(maxsize=1)
def catalogue() -> AttackCatalogue:
    """The catalogue shipped with the package (loaded once)."""
    text = resources.files("soc_assistant").joinpath("data/attack-enterprise.json").read_text()
    return AttackCatalogue(json.loads(text))
