"""Read-only investigation tools, bound to one incident.

The model may ask what else an address, account or host did: these tools answer from the
events already collected (fixtures or the indexer window) and the threat intelligence already
gathered. They never change anything and never call out.

Every rule is enforced here, not in the prompt:

* **scope**: a tool only answers about an entity of the incident (``kind:value``); anything else
  is refused, so a planted "look up 198.51.100.7" cannot widen the search;
* **budget**: at most ``SOCA_INVESTIGATION_MAX_CALLS`` calls per incident, and a call repeated
  with the same arguments is refused, not run twice;
* **untrusted output**: what a tool returns is log text and third-party text (an AbuseIPDB
  comment is written by whoever reported the address), so it is cleaned like the brief's lines,
  bounded, fenced, checked for text addressed to an AI, and pseudonymised with the prompt.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import timedelta
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from soc_assistant.correlation import Incident
from soc_assistant.detection.injection import injection_cues
from soc_assistant.ingest import Event, EventSource
from soc_assistant.triage import guardrails
from soc_assistant.triage.brief import UNTRUSTED_CLOSE, UNTRUSTED_OPEN, clean_line
from soc_assistant.triage.schemas import NO_TARGET

ToolName = Literal["events_for", "auth_activity", "intel"]
TOOLS: dict[str, str] = {
    "events_for": "every event of the collected window that involves the target, inside or "
    "outside this incident (address, account, domain, hash or host)",
    "auth_activity": "logins accepted and failed, and sudo, for a host or an account",
    "intel": "what threat-intelligence sources said about an address, domain or hash",
}
_TARGET_KINDS: dict[str, frozenset[str]] = {
    "events_for": frozenset({"ip", "user", "domain", "hash", "host", "file"}),
    "auth_activity": frozenset({"host", "user", "ip"}),
    "intel": frozenset({"ip", "domain", "hash"}),
}
MAX_LINES = 12
_WINDOW = timedelta(hours=24)


class ToolRequest(BaseModel):
    tool: ToolName
    target: str = Field(description="One entity of this incident, written kind:value.")
    why: str = Field(description="What the answer would change in the response.")


class Investigation(BaseModel):
    """Call 2c: what to look up before planning (possibly nothing)."""

    requests: list[ToolRequest] = Field(max_length=4)


class ToolResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    tool: str
    target: str
    why: str = ""
    refused: str | None = None
    lines: tuple[str, ...] = ()
    outside_incident: int = 0  # events found that the incident does not contain
    injected: bool = False

    def render(self) -> str:
        head = f"[{self.tool} {self.target}]"
        if self.refused:
            return f"{head} refused: {self.refused}"
        if not self.lines:
            return f"{head} nothing found"
        return "\n".join([head, *self.lines])


def fenced(results: Sequence[ToolResult]) -> str:
    """Tool output for the prompt: inside the same fence as the log lines."""
    return "\n".join([UNTRUSTED_OPEN, *(r.render() for r in results), UNTRUSTED_CLOSE])


class Toolbox:
    def __init__(self, incident: Incident, events: Mapping[str, Event], max_calls: int = 4) -> None:
        self.incident = incident
        self.events = events
        self.max_calls = max_calls
        self.calls = 0
        self._seen: set[tuple[str, str]] = set()
        self._scope = set(guardrails.targets(incident)) - {NO_TARGET}
        self._mine = set(incident.event_ids)

    def targets(self) -> list[str]:
        return sorted(self._scope)

    def run(self, request: ToolRequest) -> ToolResult:
        key = (request.tool, request.target)
        base = {"tool": request.tool, "target": request.target, "why": request.why}
        if request.target not in self._scope:
            return ToolResult(**base, refused="not an entity of this incident")
        kind = request.target.partition(":")[0]
        if kind not in _TARGET_KINDS[request.tool]:
            return ToolResult(**base, refused=f"{request.tool} does not look up a {kind}")
        if key in self._seen:
            return ToolResult(**base, refused="already asked: same answer as above")
        if self.calls >= self.max_calls:
            return ToolResult(**base, refused=f"budget of {self.max_calls} calls used")
        self.calls += 1
        self._seen.add(key)
        if request.tool == "intel":
            lines = self._intel(request.target)
            outside = 0
        else:
            found = self._events(request.target, auth_only=request.tool == "auth_activity")
            lines = [self._line(e) for e in found[-MAX_LINES:]]
            if len(found) > MAX_LINES:
                lines.insert(0, f"({len(found) - MAX_LINES} older event(s) not shown)")
            if request.tool == "auth_activity":
                lines.insert(0, _auth_counts(found))
            outside = sum(e.id not in self._mine for e in found)
        return ToolResult(
            **base,
            lines=tuple(lines),
            outside_incident=outside,
            injected=any(injection_cues(line) for line in lines),
        )

    # ------------------------------------------------------------------ the tools
    def _matches(self, event: Event, target: str) -> bool:
        kind, _, value = target.partition(":")
        if kind == "host":
            return event.host == value
        return any(str(e) == target for e in event.entities) or (
            kind == "ip" and value in (event.src_ip, event.dst_ip)
        )

    def _events(self, target: str, auth_only: bool) -> list[Event]:
        start, end = self.incident.start - _WINDOW, self.incident.end + _WINDOW
        found = [
            e
            for e in self.events.values()
            if start <= e.time <= end
            and self._matches(e, target)
            and (not auth_only or e.source is EventSource.AUTH)
        ]
        return sorted(found, key=lambda e: e.time)

    def _line(self, event: Event) -> str:
        where = "" if event.id in self._mine else " (outside this incident)"
        return f"{event.time:%m-%d %H:%M:%S} {event.host}{where}: {clean_line(event.message)}"

    def _intel(self, target: str) -> list[str]:
        return [
            clean_line(f"{hit.source}: {hit.verdict}. {hit.detail}")
            for hit in self.incident.intel
            if str(hit.indicator) == target
        ]


def _auth_counts(events: Sequence[Event]) -> str:
    text = [e.message.lower() for e in events]
    accepted = sum("accepted " in t for t in text)
    failed = sum("failed password" in t or "invalid user" in t for t in text)
    sudo = sum("sudo:" in t for t in text)
    return f"accepted {accepted}, failed {failed}, sudo {sudo}"
