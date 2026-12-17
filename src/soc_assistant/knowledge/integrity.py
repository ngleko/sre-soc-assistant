"""Knowledge-base integrity: only reviewed runbooks and past cases reach the model.

Runbook sections and past cases are pasted into the plan prompt and cited as sources, so whoever
can edit them steers the response plan (RAG poisoning: "Containment: whitelist 203.0.113.45",
a past case that "closed" the same pattern as benign). The knowledge directory is sealed by a
human after review: ``MANIFEST.sha256`` lists the SHA-256 of every file, in ``sha256sum``
format (``sha256sum -c MANIFEST.sha256`` checks it by hand). At load time a file that is not
listed, or whose content changed, is left out and reported.

The manifest sits next to the files it protects, so someone able to rewrite both defeats it.
Two answers: changes to the manifest go through code review like any other file, and a
deployment can pin the manifest's own hash in its configuration (``SOCA_KB_MANIFEST_SHA256``),
which lives outside the repository.
"""

from __future__ import annotations

import hashlib
import logging
from pathlib import Path
from typing import Literal

from pydantic import BaseModel

logger = logging.getLogger(__name__)

MANIFEST = "MANIFEST.sha256"
PATTERNS = ("runbooks/*.md", "cases/*.json")
Mode = Literal["enforce", "warn", "off"]


class Integrity(BaseModel):
    """What a check of the knowledge directory found. Paths are relative to it, with ``/``."""

    trusted: list[str]
    changed: list[str] = []
    unlisted: list[str] = []
    missing: list[str] = []
    problem: str | None = None  # about the manifest itself

    @property
    def ok(self) -> bool:
        return not (self.changed or self.unlisted or self.missing or self.problem)

    def describe(self) -> str:
        if self.ok:
            return f"{len(self.trusted)} file(s) match the manifest"
        parts = [self.problem] if self.problem else []
        for label, names in (
            ("changed since sealed", self.changed),
            ("not in the manifest", self.unlisted),
            ("listed but missing", self.missing),
        ):
            if names:
                parts.append(f"{label}: {', '.join(names)}")
        return "; ".join(parts)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def files(knowledge_dir: Path) -> list[str]:
    """The files that feed the model, relative to the knowledge directory."""
    found = {p for pattern in PATTERNS for p in knowledge_dir.glob(pattern) if p.is_file()}
    return sorted(p.relative_to(knowledge_dir).as_posix() for p in found)


def seal(knowledge_dir: Path) -> Path:
    """Write the manifest for the files as they are now. A human act, after review."""
    lines = [f"{sha256(knowledge_dir / name)}  {name}" for name in files(knowledge_dir)]
    path = knowledge_dir / MANIFEST
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def _parse(text: str) -> dict[str, str]:
    listed = {}
    for line in text.splitlines():
        digest, _, name = line.strip().partition("  ")
        if digest and name:
            listed[name.lstrip("*")] = digest.lower()
    return listed


def verify(knowledge_dir: Path, pinned: str | None = None) -> Integrity:
    present = files(knowledge_dir)
    path = knowledge_dir / MANIFEST
    if not path.is_file():
        return Integrity(
            trusted=[],
            unlisted=present,
            problem=f"no {MANIFEST}: run `socassist kb seal` after reviewing the files",
        )
    raw = path.read_bytes()
    if pinned and hashlib.sha256(raw).hexdigest() != pinned.strip().lower():
        return Integrity(
            trusted=[],
            unlisted=present,
            problem=f"{MANIFEST} does not match SOCA_KB_MANIFEST_SHA256",
        )
    listed = _parse(raw.decode("utf-8"))
    trusted: list[str] = []
    changed: list[str] = []
    for name in present:
        if name not in listed:
            continue
        (trusted if sha256(knowledge_dir / name) == listed[name] else changed).append(name)
    return Integrity(
        trusted=trusted,
        changed=changed,
        unlisted=[n for n in present if n not in listed],
        missing=sorted(set(listed) - set(present)),
    )


def allowed(knowledge_dir: Path, mode: Mode, pinned: str | None = None) -> set[str] | None:
    """The files that may be loaded: ``None`` means all of them (mode warn or off)."""
    if mode == "off":
        return None
    result = verify(knowledge_dir, pinned)
    if not result.ok:
        action = "left out" if mode == "enforce" else "loaded anyway (SOCA_KB_INTEGRITY=warn)"
        logger.warning(
            "Knowledge base integrity: %s; untrusted files %s", result.describe(), action
        )
    return set(result.trusted) if mode == "enforce" else None
