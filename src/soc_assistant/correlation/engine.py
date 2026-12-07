"""Correlation: group signals into incidents.

Two signals belong to the same incident when

* they share a **linking entity** (external IP, account, contacted domain, file hash) and are
  less than ``entity_window`` apart, or
* they happened on the **same host** less than ``host_gap`` apart.

Links are transitive (union-find), so a brute force, the login it led to, the SSH key planted
afterwards and the miner started the next day with that key end up in one incident.
Everything here is deterministic: same events, same incidents, same ids.
"""

from __future__ import annotations

import hashlib
from collections import defaultdict
from collections.abc import Sequence
from datetime import datetime, timedelta
from typing import Literal, TypeVar

from pydantic import BaseModel, ConfigDict

from soc_assistant.detection.signals import Signal
from soc_assistant.ingest.models import LINKING_KINDS, Entity, EntityKind

# ATT&CK Enterprise tactics in kill-chain order.
TACTIC_ORDER = (
    "Reconnaissance",
    "Resource Development",
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Credential Access",
    "Discovery",
    "Lateral Movement",
    "Collection",
    "Command and Control",
    "Exfiltration",
    "Impact",
)

_K = TypeVar("_K", Entity, str)

Severity = Literal["low", "medium", "high", "critical"]


class Incident(BaseModel):
    """A group of related signals: the unit the LLM will triage and the analyst will decide on."""

    model_config = ConfigDict(frozen=True)

    id: str
    severity: Severity
    score: int
    start: datetime
    end: datetime
    hosts: tuple[str, ...]
    techniques: tuple[str, ...]
    tactics: tuple[str, ...]
    entities: tuple[Entity, ...]
    signals: tuple[Signal, ...]
    links: tuple[str, ...]

    @property
    def event_ids(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys(i for s in self.signals for i in s.event_ids))

    def entities_of(self, kind: EntityKind) -> tuple[str, ...]:
        return tuple(e.value for e in self.entities if e.kind is kind)


class _UnionFind:
    def __init__(self, size: int) -> None:
        self.parent = list(range(size))

    def find(self, i: int) -> int:
        while self.parent[i] != i:
            self.parent[i] = self.parent[self.parent[i]]
            i = self.parent[i]
        return i

    def union(self, a: int, b: int) -> None:
        self.parent[self.find(a)] = self.find(b)


def correlate(
    signals: Sequence[Signal],
    entity_window: timedelta = timedelta(hours=24),
    host_gap: timedelta = timedelta(minutes=15),
) -> list[Incident]:
    """Group signals into incidents, most severe first."""
    # Process by start time; remember, per key, the signal that ends last. Comparing the new
    # signal's *start* with that *end* handles long signals (a 20-minute beacon series).
    ordered = sorted(signals, key=lambda s: (s.first_seen, s.id))
    groups = _UnionFind(len(ordered))
    reasons: dict[tuple[int, int], str] = {}
    latest_by_entity: dict[Entity, int] = {}
    latest_by_host: dict[str, int] = {}

    def visit(latest: dict[_K, int], key: _K, i: int, window: timedelta, why: str) -> None:
        j = latest.get(key)
        if j is not None and ordered[i].first_seen - ordered[j].last_seen <= window:
            _link(groups, reasons, j, i, why)
        if j is None or ordered[i].last_seen >= ordered[j].last_seen:
            latest[key] = i

    for i, signal in enumerate(ordered):
        for entity in sorted(signal.entities, key=str):
            if entity.kind in LINKING_KINDS:
                visit(latest_by_entity, entity, i, entity_window, f"shared {entity}")
        visit(
            latest_by_host, signal.host, i, host_gap, f"same host {signal.host} within {host_gap}"
        )

    members: dict[int, list[int]] = defaultdict(list)
    for i in range(len(ordered)):
        members[groups.find(i)].append(i)

    incidents = []
    for indices in members.values():
        group = [ordered[i] for i in indices]
        why = sorted(
            {reasons[(a, b)] for a, b in reasons if groups.find(a) == groups.find(indices[0])}
        )
        incidents.append(_incident(group, why))
    return sorted(incidents, key=lambda inc: (-inc.score, inc.start, inc.id))


def _link(
    groups: _UnionFind, reasons: dict[tuple[int, int], str], a: int, b: int, why: str
) -> None:
    if groups.find(a) != groups.find(b):
        reasons[(a, b)] = why
        groups.union(a, b)


def _incident(group: list[Signal], links: list[str]) -> Incident:
    techniques = sorted({t for s in group for t in s.techniques})
    tactics = sorted(
        {t for s in group for t in s.tactics},
        key=lambda t: TACTIC_ORDER.index(t) if t in TACTIC_ORDER else len(TACTIC_ORDER),
    )
    score = _score(group, tactics)
    entities = sorted(
        {e for s in group for e in s.entities if e.kind is not EntityKind.FILE},
        key=lambda e: (e.kind.value, e.value),
    )
    digest = hashlib.sha256("|".join(sorted(s.id for s in group)).encode()).hexdigest()[:8]
    return Incident(
        id=f"INC-{digest}",
        severity=_severity(score),
        score=score,
        start=min(s.first_seen for s in group),
        end=max(s.last_seen for s in group),
        hosts=tuple(sorted({s.host for s in group})),
        techniques=tuple(techniques),
        tactics=tuple(tactics),
        entities=tuple(entities),
        signals=tuple(sorted(group, key=lambda s: (s.first_seen, s.id))),
        links=tuple(links),
    )


def _score(group: list[Signal], tactics: list[str]) -> int:
    """Max signal level, +1 per extra kill-chain stage (capped), +1 if a detector confirms."""
    score = max(s.level for s in group)
    score += min(3, max(0, len(tactics) - 1) // 2)
    if any(s.engine == "rules" for s in group) and any(s.engine == "wazuh" for s in group):
        score += 1
    return min(score, 15)


def _severity(score: int) -> Severity:
    if score >= 13:
        return "critical"
    if score >= 10:
        return "high"
    if score >= 6:
        return "medium"
    return "low"
