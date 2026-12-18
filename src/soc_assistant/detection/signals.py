"""Signals: the units correlation works on.

A signal is either a Wazuh alert (``engine="wazuh"``) or the output of one of our behavioural
detectors (``engine="rules"``), which look at the archived events no Wazuh rule matched.
Every signal cites the ids of the events it is built from: downstream, any claim about an
incident must be traceable to real events.
"""

from __future__ import annotations

import hashlib
import itertools
import re
import statistics
from collections import defaultdict
from collections.abc import Callable, Iterable, Sequence
from datetime import datetime, timedelta
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from soc_assistant.attack import catalogue
from soc_assistant.detection.injection import ATLAS_ID, SIGNAL_NAME, injection_cues
from soc_assistant.ingest.models import (
    LINKING_KINDS,
    Entity,
    EntityKind,
    Event,
    EventSource,
    Rule,
)


class Signal(BaseModel):
    """Something worth an analyst's attention, with the evidence behind it."""

    model_config = ConfigDict(frozen=True)

    id: str
    engine: Literal["wazuh", "rules"]
    name: str
    description: str
    level: int = Field(ge=0, le=15, description="Wazuh scale: 0 (ignore) .. 15 (critical)")
    first_seen: datetime
    last_seen: datetime
    host: str
    techniques: tuple[str, ...] = ()
    tactics: tuple[str, ...] = ()
    attack_notes: tuple[str, ...] = Field(
        default=(), description="Technique ids changed or dropped by ATT&CK validation"
    )
    entities: frozenset[Entity] = frozenset()
    source_ips: frozenset[str] = Field(
        default=frozenset(),
        description="External or trusted addresses that *connected in* (actors), not "
        "destinations contacted",
    )
    event_ids: tuple[str, ...]
    count: int = Field(default=1, ge=1, description="Events aggregated into this signal")
    routine: str | None = Field(
        default=None,
        description="Id of the organisation context entry that declared it routine (ADR 0013); "
        "its level is then capped and it no longer raises the incident's score",
    )
    level_detected: int | None = Field(
        default=None, description="The level detection gave it, when routine capped it"
    )

    @property
    def time(self) -> datetime:
        """When the signal became true: a pattern is only confirmed at its last event."""
        return self.last_seen


def _signal(
    name: str,
    description: str,
    level: int,
    events: Sequence[Event],
    techniques: tuple[str, ...],
    engine: Literal["wazuh", "rules"] = "rules",
    count: int = 1,
) -> Signal:
    ids = tuple(e.id for e in events)
    digest = hashlib.sha256(f"{name}|{'|'.join(ids)}".encode()).hexdigest()[:12]
    # Ids are validated and tactics derived from the official catalogue, whatever the source says.
    attack = catalogue()
    techniques, notes = attack.normalise(techniques)
    return Signal(
        id=f"sig-{digest}",
        engine=engine,
        name=name,
        description=description,
        level=level,
        first_seen=min(e.time for e in events),
        last_seen=max(e.time for e in events),
        host=events[0].host,
        techniques=techniques,
        tactics=attack.tactics_of(techniques),
        attack_notes=tuple(notes),
        entities=frozenset().union(*(e.entities for e in events)),
        source_ips=frozenset(
            e.src_ip
            for e in events
            if e.src_ip
            and (e.trusted_src or Entity(kind=EntityKind.IP, value=e.src_ip) in e.entities)
        ),
        event_ids=ids,
        count=count,
    )


# --- Wazuh alerts --------------------------------------------------------------------------


def alert_signals(
    events: Iterable[Event], min_level: int, burst_gap: timedelta = timedelta(minutes=5)
) -> list[Signal]:
    """Wazuh alerts at or above ``min_level``, repeated alerts collapsed into one signal.

    Alerts with the same rule, host and linking entities, each less than ``burst_gap`` after the
    previous one, form a burst: eleven "non-existent user" alerts from one IP are one signal
    seen eleven times, not eleven signals.
    """
    bursts: list[tuple[Rule, list[Event]]] = []
    open_bursts: dict[tuple[str, str, frozenset[Entity]], list[Event]] = {}
    for event in sorted(events, key=lambda e: (e.time, e.id)):
        rule = event.rule
        if rule is None or rule.level < min_level:
            continue
        key = (rule.id, event.host, frozenset(e for e in event.entities if e.kind in LINKING_KINDS))
        burst = open_bursts.get(key)
        if burst is not None and event.time - burst[-1].time <= burst_gap:
            burst.append(event)
            continue
        open_bursts[key] = [event]
        bursts.append((rule, open_bursts[key]))

    signals = []
    for rule, burst in bursts:
        times = f" (x{len(burst)})" if len(burst) > 1 else ""
        signals.append(
            _signal(
                name=f"wazuh:{rule.id}",
                description=f"{rule.description}{times}",
                level=rule.level,
                events=burst,
                techniques=rule.techniques,
                engine="wazuh",
                count=len(burst),
            )
        )
    return signals


# --- Behavioural detectors -----------------------------------------------------------------

Detector = Callable[[Sequence[Event]], list[Signal]]


def detect_beaconing(
    events: Sequence[Event], min_count: int = 8, max_jitter_ratio: float = 0.2
) -> list[Signal]:
    """Regular connections from one host to one domain: command-and-control beaconing.

    Humans browse in bursts; implants call home on a timer. We flag a (host, domain) pair with at
    least ``min_count`` connections whose intervals vary by less than ``max_jitter_ratio`` of
    their mean (coefficient of variation) and whose mean is at least 10 s.
    """
    series: dict[tuple[str, str], list[Event]] = defaultdict(list)
    for event in events:
        if event.source is EventSource.PROXY and event.domain:
            series[(event.host, event.domain)].append(event)
    signals = []
    for (host, domain), conns in series.items():
        if len(conns) < min_count:
            continue
        conns.sort(key=lambda e: e.time)
        gaps = [(b.time - a.time).total_seconds() for a, b in itertools.pairwise(conns)]
        mean = statistics.fmean(gaps)
        if mean < 10 or statistics.pstdev(gaps) / mean > max_jitter_ratio:
            continue
        signals.append(
            _signal(
                name="rules:beaconing",
                description=(
                    f"{host} contacted {domain} {len(conns)} times every ~{mean:.0f} s "
                    f"(jitter {statistics.pstdev(gaps):.1f} s): periodic C2-like traffic"
                ),
                level=10,
                events=conns,
                techniques=("T1071.001",),
                count=len(conns),
            )
        )
    return signals


def detect_large_upload(events: Sequence[Event], min_bytes: int = 100_000_000) -> list[Signal]:
    """A single proxied connection moving at least ``min_bytes``: possible exfiltration."""
    signals = []
    for event in events:
        size = event.bytes or 0
        if event.source is EventSource.PROXY and size >= min_bytes:
            signals.append(
                _signal(
                    name="rules:large-transfer",
                    description=(
                        f"{event.host} transferred {size / 1e6:.0f} MB through the proxy "
                        f"to {event.domain}: possible exfiltration to a web service"
                    ),
                    level=12,
                    events=[event],
                    techniques=("T1567.002",),
                )
            )
    return signals


_ARCHIVER = re.compile(r"(?:^|/)(?:tar|zip|7z|7za|rar|gzip)\s")


def detect_archive_staging(events: Sequence[Event]) -> list[Signal]:
    """An archiver run through sudo: data collected and staged, often before exfiltration."""
    signals = []
    for event in events:
        if event.command and _ARCHIVER.search(event.command) and event.rule is not None:
            if "sudo" not in event.rule.groups:
                continue
            signals.append(
                _signal(
                    name="rules:archive-staging",
                    description=f"{event.user} archived data as root: `{event.command}`",
                    level=8,
                    events=[event],
                    techniques=("T1560.001",),
                )
            )
    return signals


_MINING_PORTS = frozenset({"3333", "4444", "5555", "7777", "14444", "45700"})
_MINER_FLAGS = re.compile(r"--donate-level|stratum\+(?:tcp|ssl)://|\bxmrig\b", re.IGNORECASE)


def detect_cryptomining(events: Sequence[Event]) -> list[Signal]:
    """Miner command lines, or proxy connections to well-known mining-pool ports."""
    hits: dict[str, list[Event]] = defaultdict(list)
    for event in events:
        port = (event.url or "").rsplit(":", 1)[-1] if event.source is EventSource.PROXY else ""
        if port in _MINING_PORTS or (event.command and _MINER_FLAGS.search(event.command)):
            hits[event.host].append(event)
    return [
        _signal(
            name="rules:cryptomining",
            description=(
                f"{host}: {len(found)} cryptomining indicator(s) "
                "(miner command-line flags or mining-pool ports)"
            ),
            level=10,
            events=found,
            techniques=("T1496",),
            count=len(found),
        )
        for host, found in hits.items()
    ]


_WEB_SCRIPT = re.compile(r"\.(?:php\d?|phtml|jsp|jspx|aspx?|cgi)$", re.IGNORECASE)
_WEB_ROOTS = ("/srv/app/", "/var/www/", "/usr/share/nginx/")
_CRON_RULES = frozenset({"2832", "2833"})


def detect_persistence(events: Sequence[Event]) -> list[Signal]:
    """Persistence Wazuh sees but does not map to ATT&CK: SSH keys, cron jobs, web shells."""
    signals = []
    for event in events:
        path = event.path or ""
        if event.source is EventSource.FIM and path.endswith("/.ssh/authorized_keys"):
            name, level, tech = "rules:ssh-key-added", 10, "T1098.004"
            text = f"SSH authorized_keys modified on {event.host}: {path}"
        elif event.source is EventSource.FIM and path.startswith(_WEB_ROOTS):
            if not _WEB_SCRIPT.search(path):
                continue
            name, level, tech = "rules:web-shell", 12, "T1505.003"
            text = f"Server-side script added under the web root of {event.host}: {path}"
        elif event.rule is not None and event.rule.id in _CRON_RULES:
            name, level, tech = "rules:cron-persistence", 7, "T1053.003"
            text = f"Crontab of {event.user or 'an account'} replaced on {event.host}"
        else:
            continue
        signals.append(_signal(name, text, level, [event], (tech,)))
    return signals


def detect_honeytokens(
    events: Sequence[Event], users: Sequence[str], files: Sequence[str]
) -> list[Signal]:
    """Any trace of a decoy account or decoy file. They exist only to be found by an intruder,
    so there is no legitimate use and no false positive: level 13."""
    user_patterns = [re.compile(rf"(?<![\w.-]){re.escape(u)}(?![\w.-])") for u in users]
    hits: dict[str, list[Event]] = defaultdict(list)  # same finding -> one signal, counted
    for event in events:
        decoy_file = next(
            (f for f in files if f in (event.url or "") or (event.path or "").endswith(f)), None
        )
        decoy_user = next(
            (u for u, p in zip(users, user_patterns, strict=True) if p.search(event.message)),
            None,
        )
        if decoy_file and event.source is EventSource.WEB:
            text = f"Decoy file {decoy_file} requested over HTTP (status {event.status})"
        elif decoy_file:
            text = f"Decoy file {decoy_file} changed on {event.host}"
        elif decoy_user:
            text = f"Decoy account {decoy_user} used on {event.host}"
        else:
            continue
        if event.src_ip:
            text += f" from {event.src_ip}"
        hits[text].append(event)
    return [
        _signal(
            "rules:honeytoken",
            text + (f" (x{len(found)})" if len(found) > 1 else ""),
            13,
            found,
            ("T1552.001",),
            count=len(found),
        )
        for text, found in hits.items()
    ]


def detect_prompt_injection(events: Sequence[Event]) -> list[Signal]:
    """Log text written for an AI reader: an attempt to blind the defenders' tooling.

    No legitimate user agent, URL or account name addresses a language model or dictates an
    incident's classification, so one such line is enough: level 12. See ``injection.py``.
    """
    hits: dict[tuple[str, str | None], list[Event]] = defaultdict(list)
    cues: dict[tuple[str, str | None], dict[str, None]] = defaultdict(dict)
    for event in events:
        if why := injection_cues(event.message):
            key = (event.host, event.src_ip)
            hits[key].append(event)
            cues[key].update(dict.fromkeys(why))
    signals = []
    for key, found in hits.items():
        text = (
            f"Log text addressed to an AI (possible prompt injection, ATLAS {ATLAS_ID}): "
            + "; ".join(cues[key])
        )
        if key[1]:
            text += f", from {key[1]}"
        if len(found) > 1:
            text += f" (x{len(found)})"
        # No ATT&CK id: the technique is ATLAS's, named in the text (see injection.py).
        signals.append(_signal(SIGNAL_NAME, text, 12, found, (), count=len(found)))
    return signals


DETECTORS: tuple[Detector, ...] = (
    detect_beaconing,
    detect_large_upload,
    detect_archive_staging,
    detect_cryptomining,
    detect_persistence,
    detect_prompt_injection,
)


def build_signals(
    events: Sequence[Event],
    min_alert_level: int,
    honeytoken_users: Sequence[str] = (),
    honeytoken_files: Sequence[str] = (),
) -> list[Signal]:
    """Wazuh alerts + every behavioural detector, ordered by the time each became true."""
    signals = alert_signals(events, min_alert_level)
    for detector in DETECTORS:
        signals.extend(detector(events))
    if honeytoken_users or honeytoken_files:
        signals.extend(detect_honeytokens(events, honeytoken_users, honeytoken_files))
    return sorted(signals, key=lambda s: (s.time, s.id))
