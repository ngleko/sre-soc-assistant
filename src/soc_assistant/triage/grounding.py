"""Grounding: deterministic checks that every claim of the LLM rests on the incident's data.

A 7B model writes fluent text that can name an address, a domain or a file that appears nowhere
in the logs. Code, not the model, decides what is kept:

* every citation (log-line alias, technique id, runbook section) must be one that was offered;
* every indicator written in free text (IP address, domain or file name, path, hash) must occur
  in the incident's data, or, for a plan step, in the runbook section it cites.

Items that fail are dropped and reported, so the analyst sees how much was removed and why.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

from pydantic import BaseModel, ConfigDict, Field

_IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.]*\w)")
_DOTTED = re.compile(r"(?<![\w./-])[a-z0-9][a-z0-9_-]*(?:\.[a-z0-9_-]+)*\.[a-z]{2,}(?![\w-])", re.I)
_PATH = re.compile(r"(?<![\w.~])(?:~/|/)(?:[\w.-]+/)*[\w.-]+")
_HASH = re.compile(r"\b[a-f0-9]{32,64}\b", re.I)

ALL_KINDS = ("ip", "dotted", "path", "hash")
IOC_KINDS = ("ip", "dotted", "hash")  # plan steps may name generic paths (/etc/cron.d)
_PATTERNS = {"ip": _IPV4, "dotted": _DOTTED, "path": _PATH, "hash": _HASH}


class GroundingIssue(BaseModel):
    model_config = ConfigDict(frozen=True)

    item: str  # "hypothesis 2", "step 4", "technique T1105"
    problem: str


class Grounding(BaseModel):
    """What the checks kept and removed."""

    checked: int = 0
    dropped: list[GroundingIssue] = Field(default_factory=list)
    summary_unverified: list[str] = Field(
        default_factory=list, description="Indicators in the summary that the data lacks."
    )

    @property
    def kept_ratio(self) -> float:
        return 1.0 if not self.checked else 1 - len(self.dropped) / self.checked


def indicators(text: str, kinds: Iterable[str] = ALL_KINDS) -> list[str]:
    """Concrete values written in ``text`` (deduplicated, in order of appearance)."""
    found: dict[str, None] = {}
    for kind in kinds:
        for match in _PATTERNS[kind].finditer(text):
            value = match.group(0).rstrip(".")
            if kind == "path" and value.count("/") < 2 and not value.startswith("~"):
                continue  # "/proc"-like single segments are too generic to check
            found[value] = None
    return list(found)


def ungrounded(text: str, corpus: str, kinds: Iterable[str] = ALL_KINDS) -> list[str]:
    """Indicators of ``text`` that do not occur in ``corpus`` (already lower-cased)."""
    return [v for v in indicators(text, kinds) if v.lower() not in corpus]


def bad_aliases(aliases: Iterable[str], allowed: Iterable[str]) -> list[str]:
    known = set(allowed)
    return [a for a in aliases if a not in known]
