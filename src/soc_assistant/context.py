"""Organisation context (ADR 0013): what the team knows that the logs do not say.

A YAML file written and reviewed by the team, sealed by a SHA-256 next to it, holds known hosts,
known accounts and **expected** (routine) activity. Detection uses the expected entries after
correlation: a signal they cover is kept, marked and capped, and the incident is scored on its
other signals, so routine work stays out of the war room while one undeclared signal keeps an
incident up. Triage shows the model what the file says about the incident's hosts and accounts,
as facts it may cite (the risk floor is unchanged).

Everything is fail-safe: a file that is missing, unsealed, changed since it was sealed or invalid
gives **no** context, so detection raises more, never less. An entry past its review date is
ignored and listed. Honeytoken and prompt-injection signals can never be covered.
"""

from __future__ import annotations

import hashlib
import ipaddress
import logging
import re
from collections.abc import Sequence
from datetime import date, datetime, time
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from soc_assistant.correlation import Incident
from soc_assistant.correlation.engine import rescore
from soc_assistant.detection.injection import SIGNAL_NAME as INJECTION_SIGNAL
from soc_assistant.detection.signals import Signal
from soc_assistant.ingest import EntityKind, Event

logger = logging.getLogger(__name__)

ROUTINE_LEVEL = 3
NEVER_COVERED = frozenset({"rules:honeytoken", INJECTION_SIGNAL})
SEAL_SUFFIX = ".sha256"
Mode = Literal["enforce", "warn", "off"]
_ANY = (ipaddress.ip_network("0.0.0.0/0"), ipaddress.ip_network("::/0"))


class _Strict(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class Asset(_Strict):
    host: str
    role: str
    owner: str = ""


class Account(_Strict):
    user: str
    kind: Literal["person", "administrator", "service"]
    owner: str = ""
    usual_sources: tuple[str, ...] = ()

    @field_validator("usual_sources")
    @classmethod
    def _networks(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return _valid_networks(value)


class Expected(_Strict):
    """Routine activity: every stated condition must hold (they are ANDed)."""

    id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{1,62}$")
    reason: str = Field(min_length=10, max_length=300)
    owner: str = Field(min_length=2)
    review_by: date
    signals: tuple[str, ...] = Field(min_length=1)
    hosts: tuple[str, ...] = ()
    users: tuple[str, ...] = ()
    sources: tuple[str, ...] = ()
    domains: tuple[str, ...] = ()
    commands: tuple[str, ...] = ()  # regular expressions, matched against the whole command
    paths: tuple[str, ...] = ()  # prefixes
    hours_utc: str | None = Field(default=None, pattern=r"^\d\d:\d\d-\d\d:\d\d$")

    @field_validator("sources")
    @classmethod
    def _sources(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return _valid_networks(value)

    @field_validator("commands")
    @classmethod
    def _regexes(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        for pattern in value:
            try:
                re.compile(pattern)
            except re.error as exc:  # not a ValueError: pydantic would let it crash the load
                raise ValueError(f"command pattern {pattern!r}: {exc}") from exc
        return value

    @model_validator(mode="after")
    def _narrow(self) -> Expected:
        if covered := sorted(NEVER_COVERED & set(self.signals)):
            raise ValueError(f"{', '.join(covered)} can never be declared routine")
        if not (self.users or self.sources or self.domains or self.commands or self.paths):
            raise ValueError(
                "an entry needs a condition besides hosts and signals "
                "(users, sources, domains, commands or paths)"
            )
        for part in (self.hours_utc or "").split("-") if self.hours_utc else ():
            time.fromisoformat(part)  # raises on 25:00 or 09:61
        return self


class OrgContext(_Strict):
    assets: tuple[Asset, ...] = ()
    accounts: tuple[Account, ...] = ()
    expected: tuple[Expected, ...] = ()

    @model_validator(mode="after")
    def _unique(self) -> OrgContext:
        ids = [e.id for e in self.expected]
        if dupes := sorted({i for i in ids if ids.count(i) > 1}):
            raise ValueError(f"duplicate expected id(s): {', '.join(dupes)}")
        return self

    def current(self, today: date) -> tuple[list[Expected], list[Expected]]:
        """(entries in force, entries past their review date)."""
        live = [e for e in self.expected if e.review_by >= today]
        return live, [e for e in self.expected if e.review_by < today]


class Loaded(BaseModel):
    """The context to use (None: none), and why, for doctor and the logs."""

    model_config = ConfigDict(frozen=True)

    context: OrgContext | None
    status: Literal["none", "sealed", "unsealed", "changed", "invalid", "missing"]
    detail: str = ""


def _valid_networks(value: tuple[str, ...]) -> tuple[str, ...]:
    for item in value:
        network = ipaddress.ip_network(item, strict=False)
        if network in _ANY:
            raise ValueError(f"{item} matches every address: name the networks")
    return value


def seal_path(path: Path) -> Path:
    return path.with_name(path.name + SEAL_SUFFIX)


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def seal(path: Path) -> Path:
    """Record the reviewed file's SHA-256 (``sha256sum`` format) next to it."""
    parse(path.read_text(encoding="utf-8"))  # never seal a file that does not load
    target = seal_path(path)
    target.write_text(f"{digest(path)}  {path.name}\n", encoding="utf-8")
    return target


def parse(text: str) -> OrgContext:
    data = yaml.safe_load(text) or {}
    if not isinstance(data, dict):
        raise ValueError("the context file must be a mapping (assets, accounts, expected)")
    return OrgContext.model_validate(data)


def load(path: Path | None, mode: Mode = "enforce", pinned: str | None = None) -> Loaded:
    """The context of ``path``, if it is sealed (``mode="warn"``: used anyway, with a warning).

    ``pinned`` (``SOCA_CONTEXT_SHA256``, kept outside the repository) replaces the seal file:
    whoever can rewrite the file and its seal side by side cannot change the configuration.
    """
    if path is None:
        return Loaded(context=None, status="none")
    if not path.is_file():
        return Loaded(context=None, status="missing", detail=f"{path} does not exist")
    try:
        context = parse(path.read_text(encoding="utf-8"))
    except (ValidationError, ValueError, yaml.YAMLError) as exc:
        return Loaded(context=None, status="invalid", detail=str(exc).splitlines()[0])
    if mode == "off":
        return Loaded(context=context, status="sealed", detail="integrity check off")
    sealed = seal_path(path)
    if pinned:
        if digest(path) == pinned.strip().lower():
            return Loaded(context=context, status="sealed", detail="pinned digest")
        status, detail = "changed", "differs from SOCA_CONTEXT_SHA256: review it, then pin it"
    elif not sealed.is_file():
        status, detail = "unsealed", f"no {sealed.name}: review it, then `socassist context seal`"
    elif sealed.read_text(encoding="utf-8").split()[0] != digest(path):
        status, detail = "changed", "changed since it was sealed: review it, then seal it again"
    else:
        return Loaded(context=context, status="sealed")
    if mode == "warn":
        logger.warning("organisation context %s, used anyway (warn mode)", detail)
        return Loaded(context=context, status=status, detail=detail)
    logger.warning("organisation context not used: %s", detail)
    return Loaded(context=None, status=status, detail=detail)


# --- detection -------------------------------------------------------------------------------


def _within(address: str, networks: Sequence[str]) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return any(ip in ipaddress.ip_network(n, strict=False) for n in networks)


def _in_hours(window: str, moment: datetime) -> bool:
    start, end = (time.fromisoformat(t) for t in window.split("-"))
    now = moment.time().replace(tzinfo=None)
    return start <= now < end if start <= end else (now >= start or now < end)


def _event_fits(entry: Expected, event: Event) -> bool:
    """Every condition the entry states holds where the event carries the field, and at least
    one of them was checked on something other than the host."""
    checked = False
    for wanted, value, test in (
        (entry.users, event.user, lambda v: v in entry.users),
        (entry.sources, event.src_ip, lambda v: _within(v, entry.sources)),
        (entry.domains, event.domain, lambda v: v in entry.domains),
        (entry.commands, event.command, lambda v: any(re.fullmatch(p, v) for p in entry.commands)),
        (entry.paths, event.path, lambda v: v.startswith(entry.paths)),
    ):
        if wanted and value:
            if not test(value):
                return False
            checked = True
    if entry.hosts and event.host not in entry.hosts:
        return False
    if entry.hours_utc and not _in_hours(entry.hours_utc, event.time):
        return False
    return checked


def _covering(
    signal: Signal, entries: Sequence[Expected], events: dict[str, Event], actors: set[str]
) -> Expected | None:
    if signal.name in NEVER_COVERED:
        return None
    found = [events[i] for i in signal.event_ids if i in events]
    if len(found) != len(signal.event_ids):
        return None  # evidence missing: never assume it was routine
    for entry in entries:
        if signal.name not in entry.signals:
            continue
        # the whole incident's sources, not only this signal's: sudo lines carry no address
        if entry.sources and not all(_within(a, entry.sources) for a in actors):
            continue
        if all(_event_fits(entry, e) for e in found):
            return entry
    return None


def apply(
    incidents: Sequence[Incident],
    events: Sequence[Event],
    context: OrgContext | None,
    today: date,
) -> list[Incident]:
    """Mark routine signals, cap them and rescore their incidents; ids do not change."""
    if context is None:
        return list(incidents)
    entries, _expired = context.current(today)
    by_id = {e.id: e for e in events}
    out = []
    for incident in incidents:
        # every address a session of this incident came from, internal ones included (a CI
        # runner is internal, and so is a compromised neighbour), plus the actors correlation saw
        actors = {ip for s in incident.signals for ip in s.source_ips} | {
            e.src_ip for i in incident.event_ids if (e := by_id.get(i)) and e.src_ip
        }
        signals = []
        for signal in incident.signals:
            entry = _covering(signal, entries, by_id, actors) if entries else None
            if entry is None:
                signals.append(signal)
            else:
                signals.append(
                    signal.model_copy(
                        update={
                            "routine": entry.id,
                            "level": min(signal.level, ROUTINE_LEVEL),
                            "level_detected": signal.level,
                        }
                    )
                )
        notes = notes_for(incident, context, signals, entries)
        out.append(rescore(incident, signals, notes))
    return sorted(out, key=lambda inc: (-inc.score, inc.start, inc.id))


def notes_for(
    incident: Incident,
    context: OrgContext,
    signals: Sequence[Signal],
    entries: Sequence[Expected],
) -> tuple[str, ...]:
    """What the file says about this incident: routine entries used, its hosts, its accounts.

    Written from the reviewed file only (a host or account is named when the incident holds
    exactly that value), so these lines may sit above the untrusted fence of the brief. The
    owners of hosts and accounts are left out: they may name a person, the model does not need
    them, and a hosted model would receive them (a routine's owner is a team, and it is shown).
    """
    notes = []
    used = {s.routine for s in signals if s.routine}
    for entry in entries:
        if entry.id in used:
            which = [f"S{n}" for n, s in enumerate(signals, start=1) if s.routine == entry.id]
            notes.append(
                f"Routine '{entry.id}' covers {' '.join(which)}: {entry.reason} "
                f"(owner {entry.owner}, review by {entry.review_by})"
            )
    hosts = set(incident.hosts)
    for asset in context.assets:
        if asset.host in hosts:
            notes.append(f"Host {asset.host}: {asset.role}")
    users = set(incident.entities_of(EntityKind.USER))
    for account in context.accounts:
        if account.user in users:
            sources = (
                f", usually connects from {', '.join(account.usual_sources)}"
                if account.usual_sources
                else ""
            )
            notes.append(f"Account {account.user}: {account.kind}{sources}")
    return tuple(notes)


class EntryUse(BaseModel):
    id: str
    review_by: date
    expired: bool
    signals: int = 0
    incidents: int = 0
    events: int = 0


def usage(incidents: Sequence[Incident], context: OrgContext, today: date) -> list[EntryUse]:
    """Per entry, what it covered: the numbers a review of the exception needs."""
    live, expired = context.current(today)
    rows = {e.id: EntryUse(id=e.id, review_by=e.review_by, expired=False) for e in live}
    rows |= {e.id: EntryUse(id=e.id, review_by=e.review_by, expired=True) for e in expired}
    for incident in incidents:
        seen = set()
        for signal in incident.signals:
            if signal.routine in rows:
                row = rows[signal.routine]
                row.signals += 1
                row.events += len(signal.event_ids)
                seen.add(signal.routine)
        for entry_id in seen:
            rows[entry_id].incidents += 1
    return list(rows.values())
