"""Case memory: past incidents, how they were resolved, and which ones resemble a new incident.

* Every triage is saved as an **open** case (``.data/cases.jsonl``, append-only: each change is
  a new line, the last one wins, history is kept).
* A human closes it with the root cause, the resolution and the lessons learned: the memory
  only ever learns what an analyst confirmed, never what the model guessed.
* Reviewed past cases can also ship with the knowledge base (``knowledge/cases/*.json``).
* For a new incident, **closed** cases are ranked by shared ATT&CK techniques and by wording
  (BM25 over the case text), and each match says why it matched.
"""

from __future__ import annotations

import fcntl
import json
from collections.abc import Iterable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from soc_assistant.attack import catalogue
from soc_assistant.correlation import Incident
from soc_assistant.knowledge import BM25, Chunk, ChunkKind


class Case(BaseModel):
    model_config = ConfigDict(frozen=True)

    id: str
    title: str
    incident_id: str | None = None
    origin: Literal["knowledge", "triage"] = "triage"
    status: Literal["open", "closed"] = "open"
    opened: datetime
    closed: datetime | None = None
    classification: str = "undetermined"
    hosts: list[str] = Field(default_factory=list)
    techniques: list[str] = Field(default_factory=list)
    entities: list[str] = Field(default_factory=list)
    summary: str = ""
    root_cause: str = ""
    resolution: str = ""
    lessons: str = ""

    def text(self) -> str:
        """What similarity and the LLM read: the story and, above all, how it ended."""
        attack = catalogue()
        names = "; ".join(f"{t} {attack.name(t) or ''}".strip() for t in self.techniques)
        parts = [
            f"{self.title} ({self.classification}).",
            f"Techniques: {names}." if names else "",
            self.summary,
            f"Root cause: {self.root_cause}" if self.root_cause else "",
            f"Resolution: {self.resolution}" if self.resolution else "",
            f"Lessons: {self.lessons}" if self.lessons else "",
        ]
        return "\n".join(p for p in parts if p)

    def to_chunk(self) -> Chunk:
        when = f", closed {self.closed:%Y-%m-%d}" if self.closed else ""
        return Chunk(
            id=f"case:{self.id}",
            kind=ChunkKind.CASE,
            title=f"Past case {self.id}: {self.title}",
            text=self.text(),
            source=f"case {self.id} ({self.origin}{when})",
            techniques=tuple(self.techniques),
        )


class SimilarCase(BaseModel):
    model_config = ConfigDict(frozen=True)

    case: Case
    score: float
    reasons: list[str]


class CaseStore:
    """Cases shipped with the knowledge base + cases saved by this installation."""

    def __init__(
        self, knowledge_dir: Path | None, path: Path, allowed: set[str] | None = None
    ) -> None:
        """``allowed``: shipped case files that passed the integrity check (``cases/x.json``)."""
        self.knowledge_dir = knowledge_dir
        self.path = path
        self.allowed = allowed

    def all(self) -> list[Case]:
        cases: dict[str, Case] = {}
        if self.knowledge_dir is not None and self.knowledge_dir.is_dir():
            for file in sorted(self.knowledge_dir.glob("*.json")):
                if self.allowed is not None and f"cases/{file.name}" not in self.allowed:
                    continue
                for raw in json.loads(file.read_text(encoding="utf-8")):
                    case = Case.model_validate({**raw, "origin": "knowledge"})
                    cases[case.id] = case
        if self.path.exists():
            for line in self.path.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    case = Case.model_validate_json(line)
                    cases[case.id] = case  # last version wins
        return sorted(cases.values(), key=lambda c: c.opened)

    def get(self, case_id: str) -> Case | None:
        return next((c for c in self.all() if c.id == case_id), None)

    def save(self, case: Case) -> Case:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # The lock retention takes to rewrite the file: no case appended during it is lost.
        with self.path.with_suffix(".lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            with self.path.open("a", encoding="utf-8") as out:
                out.write(case.model_dump_json() + "\n")
        return case

    def close(
        self,
        case_id: str,
        *,
        root_cause: str,
        resolution: str,
        lessons: str = "",
        classification: str | None = None,
        when: datetime | None = None,
    ) -> Case:
        case = self.get(case_id)
        if case is None:
            raise KeyError(case_id)
        if case.origin == "knowledge":
            raise ValueError(f"{case_id} ships with the knowledge base: edit it there")
        return self.save(
            case.model_copy(
                update={
                    "status": "closed",
                    "closed": when or datetime.now(UTC),
                    "root_cause": root_cause.strip(),
                    "resolution": resolution.strip(),
                    "lessons": lessons.strip(),
                    "classification": classification or case.classification,
                }
            )
        )


def case_id_for(incident_id: str) -> str:
    return "CASE-" + incident_id.removeprefix("INC-")


def open_case(
    incident: Incident, summary: str, classification: str, techniques: Iterable[str]
) -> Case:
    """An open case for a triaged incident (the analyst completes and closes it)."""
    return Case(
        id=case_id_for(incident.id),
        title=f"{incident.severity} incident on {', '.join(incident.hosts)}",
        incident_id=incident.id,
        opened=incident.start,
        classification=classification,
        hosts=list(incident.hosts),
        techniques=list(dict.fromkeys(techniques)),
        entities=[str(e) for e in incident.entities],
        summary=summary,
    )


def _family(techniques: Iterable[str]) -> set[str]:
    """Techniques and their parents: T1053.003 also matches a past T1053.005 at parent level."""
    return {t for tid in techniques for t in (tid, tid.split(".")[0])}


def similar_cases(
    incident: Incident, cases: Sequence[Case], k: int = 2, min_score: float = 0.15
) -> list[SimilarCase]:
    """Closed cases most like ``incident``: 60 % shared techniques, 40 % wording (BM25).

    A case must share at least one technique (or parent technique) with the incident.
    """
    closed = [
        c for c in cases if c.status == "closed" and c.incident_id != incident.id and c.techniques
    ]
    if not closed:
        return []
    query = " ".join(
        [*(s.description for s in incident.signals), *incident.tactics, *incident.hosts]
    )
    words = BM25([c.text() for c in closed]).scores(query)
    top_words = max(words) or 1.0
    mine = _family(incident.techniques)
    ranked = []
    for case, word_score in zip(closed, words, strict=True):
        theirs = _family(case.techniques)
        if not mine & theirs:
            continue  # wording alone is relative to the best match: never enough on its own
        shared = sorted(t for t in mine & theirs if "." in t or t in incident.techniques)
        overlap = len(mine & theirs) / len(mine | theirs) if mine | theirs else 0.0
        score = round(0.6 * overlap + 0.4 * word_score / top_words, 3)
        if score < min_score:
            continue
        reasons = []
        if shared:
            reasons.append("shared techniques " + " ".join(shared))
        if word_score:
            reasons.append(f"similar wording ({word_score / top_words:.0%} of the best match)")
        ranked.append(SimilarCase(case=case, score=score, reasons=reasons))
    return sorted(ranked, key=lambda s: -s.score)[:k]
