"""Knowledge chunks: runbook sections and ATT&CK techniques, each with its provenance."""

from __future__ import annotations

import hashlib
import json
import re
from enum import StrEnum
from functools import cached_property
from importlib import resources
from pathlib import Path

from pydantic import BaseModel, ConfigDict

from soc_assistant.attack import catalogue


class ChunkKind(StrEnum):
    RUNBOOK = "runbook"
    ATTACK = "attack"
    CASE = "case"  # a resolved past incident (case memory), never stored in the index


class Chunk(BaseModel):
    """One retrievable unit. ``id`` is what the LLM cites and what the grounding check verifies."""

    model_config = ConfigDict(frozen=True)

    id: str  # runbook:cryptomining#triage | attack:T1036.005
    kind: ChunkKind
    title: str
    text: str
    source: str  # where a human can read it: file and lines, or dataset and version
    techniques: tuple[str, ...] = ()

    @cached_property
    def digest(self) -> str:
        """Changes whenever the text does: cached embeddings are reused only when it matches."""
        return hashlib.sha256(f"{self.title}\n{self.text}".encode()).hexdigest()[:16]

    def render(self, limit: int = 1200) -> str:
        text = self.text if len(self.text) <= limit else self.text[:limit].rsplit(" ", 1)[0] + " …"
        return f"[{self.id}] {self.title}\n{text}"


_FRONT = re.compile(r"\A---\n(.*?)\n---\n", re.DOTALL)


def _front_matter(text: str) -> tuple[dict[str, str], str, int]:
    """Minimal ``key: value`` front matter (no YAML dependency). Returns fields, body, offset."""
    match = _FRONT.match(text)
    if not match:
        return {}, text, 0
    fields = {}
    for line in match.group(1).splitlines():
        key, _, value = line.partition(":")
        fields[key.strip()] = value.strip()
    return fields, text[match.end() :], match.group(0).count("\n")


def _slug(heading: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", heading.lower()).strip("-")


def load_runbook(path: Path, root: Path | None = None) -> list[Chunk]:
    """Split a runbook into one chunk per ``##`` section (sections are written to stand alone)."""
    fields, body, offset = _front_matter(path.read_text(encoding="utf-8"))
    runbook_id = fields.get("id") or path.stem
    title = fields.get("title") or runbook_id
    techniques = tuple(t for t in re.findall(r"T\d{4}(?:\.\d{3})?", fields.get("techniques", "")))
    shown = path.relative_to(root) if root and path.is_relative_to(root) else path

    chunks: list[Chunk] = []
    heading, start, lines = "", 0, []
    for number, line in enumerate([*body.splitlines(), "## "], start=offset + 1):
        if not line.startswith("## "):
            lines.append(line)
            continue
        text = "\n".join(lines).strip()
        if heading and text:
            chunks.append(
                Chunk(
                    id=f"runbook:{runbook_id}#{_slug(heading)}",
                    kind=ChunkKind.RUNBOOK,
                    title=f"{title} — {heading}",
                    text=text,
                    source=f"{shown}:{start}-{number - 1}",
                    techniques=techniques,
                )
            )
        heading, start, lines = line[3:].strip(), number, []
    return chunks


def load_runbooks(directory: Path, allowed: set[str] | None = None) -> list[Chunk]:
    """Every runbook of ``directory``; with ``allowed``, only those it lists (``runbooks/x.md``)."""
    root = directory.parent.parent if directory.name == "runbooks" else directory
    paths = sorted(directory.glob("*.md"))
    if allowed is not None:
        paths = [p for p in paths if f"{directory.name}/{p.name}" in allowed]
    return [c for path in paths for c in load_runbook(path, root)]


def attack_chunks() -> list[Chunk]:
    """One chunk per active ATT&CK technique, from the extract shipped with the package."""
    data = json.loads(
        resources.files("soc_assistant.data")
        .joinpath("attack-descriptions.json")
        .read_text(encoding="utf-8")
    )
    attack = catalogue()
    chunks = []
    for tid, description in data["descriptions"].items():
        name = attack.name(tid) or tid
        if "." in tid:  # sub-technique: "Masquerading: Match Legitimate Resource Name..."
            name = f"{attack.name(tid.split('.')[0])}: {name}"
        tactics = ", ".join(attack.tactics_of([tid]))
        chunks.append(
            Chunk(
                id=f"attack:{tid}",
                kind=ChunkKind.ATTACK,
                title=f"{tid} {name}",
                text=f"Tactics: {tactics}. {description}",
                source=f"MITRE ATT&CK Enterprise {data['version']}",
                techniques=(tid,),
            )
        )
    return chunks
