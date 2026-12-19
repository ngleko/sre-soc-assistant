"""Continuous mode: read the indexer incrementally, follow incidents as they grow (ADR 0011).

The loop is split in two so that the decisions can be tested without a SIEM, a model or a chat:

* :func:`reconcile` (pure) compares a fresh correlation of the window with what is already
  tracked: which incidents are new, which grew, which merged, which are only background noise;
* :class:`Watcher` reads, keeps the window, calls :func:`reconcile`, spends the triage budget and
  hands every outcome to a :class:`Sink` (the war room, or the console with ``--dry-run``).

A tracked incident keeps the id it was first seen with. It is matched to later correlations by
the *events* they share: event ids are stable, while signal and incident ids are hashes of what
they contain and change as an incident grows.
"""

from __future__ import annotations

import json
import logging
import os
from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Literal, Protocol

from pydantic import BaseModel, Field

from soc_assistant.config import Settings
from soc_assistant.correlation import Incident
from soc_assistant.ingest import Event
from soc_assistant.ingest.models import EntityKind
from soc_assistant.intel.models import IntelHit
from soc_assistant.intel.providers import IntelProvider
from soc_assistant.pipeline import Detection

log = logging.getLogger(__name__)

SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}
# Wazuh rule groups of a failed authentication: what the Internet does to any exposed server.
FAILED_AUTH = frozenset({"authentication_failed", "authentication_failures", "invalid_login"})

Status = Literal["noise", "below", "queued", "triaged", "merged"]


def is_noise(incident: Incident, events: Mapping[str, Event]) -> bool:
    """Every event of the incident is a failed authentication: background noise.

    One success, one command, one file changed by the same actor, and correlation puts it in
    the incident, which then stops being noise.
    """
    found = [events[i] for i in incident.event_ids if i in events]
    return bool(found) and all(
        e.rule is not None and FAILED_AUTH.intersection(e.rule.groups) for e in found
    )


class Tracked(BaseModel):
    """An incident the watch has seen, under the id it was first seen with."""

    id: str
    status: Status
    seen: datetime  # its first event: the oldest tracked incident absorbs the others
    end: datetime
    severity: str
    techniques: list[str] = Field(default_factory=list)
    hosts: list[str] = Field(default_factory=list)
    event_ids: set[str] = Field(default_factory=set)
    merged_into: str | None = None
    retriage: bool = False


class NoiseTally(BaseModel):
    """What a host's background-noise thread will summarise next."""

    events: int = 0
    sources: dict[str, int] = Field(default_factory=dict)
    below: list[str] = Field(default_factory=list)  # "id severity: first signal"


class WatchState(BaseModel):
    cursor: datetime | None = None
    tracked: dict[str, Tracked] = Field(default_factory=dict)
    triaged_at: list[datetime] = Field(default_factory=list)
    digest_at: dict[str, datetime] = Field(default_factory=dict)
    noise: dict[str, NoiseTally] = Field(default_factory=dict)


class StateStore:
    """``.data/watch/state.json``, replaced atomically: a crash never leaves half a file."""

    def __init__(self, directory: Path) -> None:
        self.directory = directory
        self.path = directory / "state.json"

    def load(self) -> WatchState:
        if not self.path.exists():
            return WatchState()
        return WatchState.model_validate_json(self.path.read_text())

    def save(self, state: WatchState) -> None:
        self.directory.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(state.model_dump_json(indent=1))
        os.replace(tmp, self.path)


# --- Snapshots: the incidents chat serve did not detect itself ---------------------------------


def snapshot_path(data_dir: Path, incident_id: str) -> Path:
    return data_dir / "watch" / "incidents" / f"{incident_id}.json"


def write_snapshot(data_dir: Path, incident: Incident, events: Mapping[str, Event]) -> None:
    """The incident as triaged, with its events. Written once: the session stays on it."""
    path = snapshot_path(data_dir, incident.id)
    if path.exists():
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    body = {
        "incident": incident.model_dump(mode="json"),
        "events": [events[i].model_dump(mode="json") for i in incident.event_ids if i in events],
    }
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(body))
    os.replace(tmp, path)


def read_snapshot(data_dir: Path, incident_id: str) -> tuple[Incident, dict[str, Event]] | None:
    if not incident_id.startswith("INC-") or "/" in incident_id:
        return None
    path = snapshot_path(data_dir, incident_id)
    if not path.exists():
        return None
    body = json.loads(path.read_text())
    events = [Event.model_validate(e) for e in body["events"]]
    return Incident.model_validate(body["incident"]), {e.id: e for e in events}


# --- Reconciliation (pure) -----------------------------------------------------------------------


class Growth(BaseModel):
    id: str
    new_signals: list[str]  # descriptions, untrusted: escaped by whoever posts them
    new_events: int
    severity_from: str
    severity_to: str


class Changes(BaseModel):
    new: list[str] = Field(default_factory=list)
    grown: list[Growth] = Field(default_factory=list)
    merged: list[tuple[str, str]] = Field(default_factory=list)  # (absorbed, kept)
    promoted: list[str] = Field(default_factory=list)  # left the noise or the low band
    current: dict[str, Incident] = Field(default_factory=dict)  # tracked id -> incident (renamed)


def _rank(severity: str) -> int:
    return SEVERITY_RANK.get(severity, 0)


def _tally(state: WatchState, incident: Incident, new_events: int, noise: bool, tid: str) -> None:
    for host in incident.hosts:
        tally = state.noise.setdefault(host, NoiseTally())
        if noise:
            tally.events += new_events
            for ip in incident.entities_of(EntityKind.IP):
                tally.sources[ip] = tally.sources.get(ip, 0) + new_events
        else:
            first = incident.signals[0].description if incident.signals else ""
            line = f"{tid} {incident.severity}: {first}"
            if line not in tally.below:
                tally.below.append(line)


def reconcile(state: WatchState, detection: Detection, min_severity: str) -> Changes:
    """Update ``state`` with a fresh correlation; return what changed. Deterministic."""
    changes = Changes()
    events = detection.events_by_id
    owner_of: dict[str, str] = {
        e: t.id for t in state.tracked.values() if t.status != "merged" for e in t.event_ids
    }
    for incident in sorted(detection.incidents, key=lambda i: (i.start, i.id)):
        ids = set(incident.event_ids)
        owners = Counter(owner_of[e] for e in ids if e in owner_of)
        new = ids - owner_of.keys()
        noise = is_noise(incident, events)
        wanted = _rank(incident.severity) >= _rank(min_severity)
        if not owners:
            tid = incident.id
            while tid in state.tracked:  # an old, pruned-then-reborn hash: keep ids unique
                tid += "x"
            status: Status = "noise" if noise else ("queued" if wanted else "below")
            state.tracked[tid] = Tracked(
                id=tid,
                status=status,
                seen=incident.start,
                end=incident.end,
                severity=incident.severity,
                techniques=list(incident.techniques),
                hosts=list(incident.hosts),
                event_ids=ids,
            )
            changes.new.append(tid)
            if status in ("noise", "below"):
                _tally(state, incident, len(ids), noise, tid)
        else:
            # The oldest tracked incident absorbs the others: its thread is the one people know.
            ordered = sorted(owners, key=lambda t: (state.tracked[t].seen, t))
            tid = ordered[0]
            tracked = state.tracked[tid]
            for other_id in ordered[1:]:
                other = state.tracked[other_id]
                other.status, other.merged_into = "merged", tid
                tracked.event_ids |= other.event_ids
                for e in other.event_ids:
                    owner_of[e] = tid
                changes.merged.append((other_id, tid))
            if new:
                before_sev, before_tech = tracked.severity, set(tracked.techniques)
                new_signals = [
                    f"{s.description} on {s.host}"
                    for s in incident.signals
                    if not set(s.event_ids) <= tracked.event_ids
                ]
                tracked.event_ids |= ids
                tracked.end = max(tracked.end, incident.end)
                tracked.severity = incident.severity
                tracked.techniques = sorted(before_tech | set(incident.techniques))
                tracked.hosts = sorted(set(tracked.hosts) | set(incident.hosts))
                if tracked.status in ("noise", "below"):
                    if not noise and wanted:
                        tracked.status = "queued"
                        changes.promoted.append(tid)
                    else:
                        _tally(state, incident, len(new), noise, tid)
                elif tracked.status == "triaged":
                    changes.grown.append(
                        Growth(
                            id=tid,
                            new_signals=new_signals,
                            new_events=len(new),
                            severity_from=before_sev,
                            severity_to=incident.severity,
                        )
                    )
                    if (
                        _rank(incident.severity) > _rank(before_sev)
                        or not set(incident.techniques) <= before_tech
                    ):
                        tracked.retriage = True
        for e in new:
            owner_of[e] = tid
        current = changes.current.get(tid)
        if current is None or len(ids) > len(current.event_ids):
            changes.current[tid] = incident.model_copy(update={"id": tid})
    return changes


# --- Threat intelligence across cycles ---------------------------------------------------------


class IntelCache:
    """Remembers external answers between cycles: the window is enriched again every minute,
    and a free quota would be gone in an hour. Errors are not remembered: they are retried."""

    def __init__(self, providers: Sequence[IntelProvider]) -> None:
        self._providers = list(providers)
        self.answers: dict[tuple[str, str], IntelHit | None] = {}

    def providers(self) -> list[IntelProvider]:
        out: list[IntelProvider] = []
        for provider in self._providers:
            if provider.external:
                out += [_Remembered(self, provider), _Asked(self, provider)]
            else:
                out.append(provider)
        return out


class _Remembered:
    """What an external source already said: answered locally, nothing leaves."""

    external = False

    def __init__(self, cache: IntelCache, provider: IntelProvider) -> None:
        self.cache, self.provider, self.name = cache, provider, provider.name

    def supports(self, entity: object) -> bool:
        return (self.name, str(entity)) in self.cache.answers

    def lookup(self, entity: object) -> IntelHit | None:
        return self.cache.answers[(self.name, str(entity))]


class _Asked:
    """The external source, for what it was never asked."""

    external = True

    def __init__(self, cache: IntelCache, provider: IntelProvider) -> None:
        self.cache, self.provider, self.name = cache, provider, provider.name

    def supports(self, entity: object) -> bool:
        key = (self.name, str(entity))
        return key not in self.cache.answers and self.provider.supports(entity)  # type: ignore[arg-type]

    def lookup(self, entity: object) -> IntelHit | None:
        hit = self.provider.lookup(entity)  # type: ignore[arg-type]
        self.cache.answers[(self.name, str(entity))] = hit
        return hit


# --- The loop -------------------------------------------------------------------------------------


class Sink(Protocol):
    """Where the watch's outcomes go. Each call may raise: the watch retries what matters."""

    def triage(self, incident: Incident, events: Mapping[str, Event]) -> None:
        """Triage a new incident and open its thread (idempotent: one thread per incident)."""

    def retriage(self, incident: Incident, events: Mapping[str, Event]) -> None:
        """Triage a grown incident again, in its existing thread."""

    def grown(self, growth: Growth, incident: Incident | None) -> None: ...

    def merged(self, absorbed: str, kept: str) -> None: ...

    def noise(self, host: str, tally: NoiseTally, since: datetime | None) -> None: ...


class CycleReport(BaseModel):
    read: int
    window: int
    incidents: int
    new: int
    grown: int
    merged: int
    promoted: int
    triaged: int
    queued: int
    digests: int
    errors: list[str] = Field(default_factory=list)


def _now() -> datetime:
    return datetime.now(UTC)


class Watcher:
    """One watch: its window of events, its state, its budget. Call :meth:`cycle` repeatedly."""

    def __init__(
        self,
        settings: Settings,
        store: StateStore,
        fetch: Callable[[datetime, datetime], Iterable[Event]],
        detect: Callable[[list[Event]], Detection],
        sink: Sink,
        clock: Callable[[], datetime] = _now,
        persist: bool = True,
    ) -> None:
        self.settings = settings
        self.store = store
        self.fetch = fetch
        self.detect = detect
        self.sink = sink
        self.clock = clock
        self.persist = persist
        self.state = store.load()
        self.window: dict[str, Event] = {}
        self._loaded = False  # the window is in memory only: refilled once after a start

    def _save(self) -> None:
        if self.persist:
            self.store.save(self.state)

    def cycle(self) -> CycleReport:
        """Read, correlate, reconcile, report, triage within budget. Raises on a read failure
        (the cursor then stays where it was)."""
        now = self.clock()
        span = timedelta(hours=self.settings.entity_window_h)
        horizon = now - span
        if self._loaded and self.state.cursor is not None:
            since = max(
                self.state.cursor - timedelta(seconds=self.settings.watch_overlap_s), horizon
            )
        else:
            since = horizon
        fetched = list(self.fetch(since, now))
        self._loaded = True
        for event in fetched:
            self.window[event.id] = event
        self.window = {k: e for k, e in self.window.items() if e.time >= horizon}

        if self.settings.retention_days:
            # Retention: forget what it tracked about old incidents, never one still in the
            # window (it would come back as new and be triaged again).
            forget = min(now - timedelta(days=self.settings.retention_days), horizon)
            self.state.tracked = {k: t for k, t in self.state.tracked.items() if t.end >= forget}

        detection = self.detect(sorted(self.window.values(), key=lambda e: (e.time, e.id)))
        changes = reconcile(self.state, detection, self.settings.watch_min_severity)
        self.state.cursor = now
        self.state.tracked = {
            k: t for k, t in self.state.tracked.items() if t.end >= horizon or k in changes.current
        }
        self._save()

        errors: list[str] = []
        for absorbed, kept in changes.merged:
            self._attempt(errors, f"merge {absorbed}", self.sink.merged, absorbed, kept)
        for growth in changes.grown:
            current = changes.current.get(growth.id)
            self._attempt(errors, f"update {growth.id}", self.sink.grown, growth, current)
        digests = self._digests(now, errors)
        triaged = self._triage(changes.current, detection.events_by_id, now, errors)
        self._save()
        queued = sum(
            t.status == "queued" or (t.status == "triaged" and t.retriage)
            for t in self.state.tracked.values()
        )
        return CycleReport(
            read=len(fetched),
            window=len(self.window),
            incidents=len(detection.incidents),
            new=len(changes.new),
            grown=len(changes.grown),
            merged=len(changes.merged),
            promoted=len(changes.promoted),
            triaged=triaged,
            queued=queued,
            digests=digests,
            errors=errors,
        )

    @staticmethod
    def _attempt(errors: list[str], what: str, call: Callable[..., None], *args: object) -> bool:
        try:
            call(*args)
        except Exception as exc:  # the chat or the model is down: report, carry on
            log.warning("%s failed: %s", what, exc)
            errors.append(f"{what}: {exc}")
            return False
        return True

    def _digests(self, now: datetime, errors: list[str]) -> int:
        every = timedelta(minutes=self.settings.watch_digest_min)
        posted = 0
        for host, tally in sorted(self.state.noise.items()):
            if not (tally.events or tally.below):
                continue
            last = self.state.digest_at.get(host)
            if last is not None and now - last < every:
                continue
            if self._attempt(errors, f"noise digest {host}", self.sink.noise, host, tally, last):
                self.state.digest_at[host] = now
                self.state.noise[host] = NoiseTally()
                posted += 1
        return posted

    def _triage(
        self,
        current: Mapping[str, Incident],
        events: Mapping[str, Event],
        now: datetime,
        errors: list[str],
    ) -> int:
        self.state.triaged_at = [t for t in self.state.triaged_at if now - t < timedelta(hours=1)]
        waiting = [
            t
            for t in self.state.tracked.values()
            if (t.status == "queued" or (t.status == "triaged" and t.retriage)) and t.id in current
        ]
        waiting.sort(key=lambda t: (-_rank(t.severity), t.seen, t.id))
        done = 0
        for tracked in waiting:
            if len(self.state.triaged_at) >= self.settings.watch_max_triages_per_hour:
                break
            call = self.sink.triage if tracked.status == "queued" else self.sink.retriage
            if not self._attempt(errors, f"triage {tracked.id}", call, current[tracked.id], events):
                break  # the model or the chat is down: the queue waits for the next cycle
            tracked.status, tracked.retriage = "triaged", False
            self.state.triaged_at.append(now)
            self._save()
            done += 1
        return done
