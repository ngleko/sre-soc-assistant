"""Behavioural detectors, correlation, and the whole pipeline against the lab's ground truth."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from soc_assistant.config import Settings
from soc_assistant.correlation import Incident, correlate
from soc_assistant.detection import build_signals
from soc_assistant.detection.signals import (
    alert_signals,
    detect_archive_staging,
    detect_beaconing,
    detect_cryptomining,
    detect_large_upload,
    detect_persistence,
)
from soc_assistant.ingest import Entity, EntityKind, Event, EventSource, Rule, load_fixtures

ROOT = Path(__file__).resolve().parent.parent
T0 = datetime(2026, 12, 7, 3, 0, tzinfo=UTC)
_counter = iter(range(10_000))


def ev(
    seconds: float = 0,
    host: str = "srv-ssh-01",
    source: EventSource = EventSource.AUTH,
    rule: Rule | None = None,
    entities: tuple[Entity, ...] = (),
    **fields: Any,
) -> Event:
    return Event(
        id=f"evt-{next(_counter)}",
        time=T0 + timedelta(seconds=seconds),
        host=host,
        source=source,
        message="test",
        rule=rule,
        entities=frozenset({Entity(kind=EntityKind.HOST, value=host), *entities}),
        **fields,
    )


def rule(rule_id: str = "5710", level: int = 5, groups: tuple[str, ...] = ()) -> Rule:
    return Rule(id=rule_id, level=level, description=f"rule {rule_id}", groups=groups)


IP = Entity(kind=EntityKind.IP, value="203.0.113.45")
USER = Entity(kind=EntityKind.USER, value="deploy")


# --- detectors ---------------------------------------------------------------------------------


def proxy(seconds: float, domain: str = "c2.example", size: int = 4000, url: str = "") -> Event:
    return ev(
        seconds,
        source=EventSource.PROXY,
        domain=domain,
        bytes=size,
        url=url or f"{domain}:443",
    )


def test_regular_connections_are_beaconing() -> None:
    beacons = [proxy(60 * i + (i % 3)) for i in range(10)]
    [signal] = detect_beaconing(beacons)
    assert signal.techniques == ("T1071.001",)
    assert signal.count == 10
    assert signal.first_seen == beacons[0].time
    assert signal.last_seen == beacons[-1].time


@pytest.mark.parametrize(
    "offsets",
    [
        [0, 5, 7, 300, 302, 900, 1500, 1503, 2400, 2401],  # human bursts
        [60 * i for i in range(5)],  # too few
        [2 * i for i in range(20)],  # too fast to be a timer we care about
    ],
)
def test_irregular_or_short_series_are_not_beaconing(offsets: list[int]) -> None:
    assert detect_beaconing([proxy(t) for t in offsets]) == []


def test_large_upload_threshold() -> None:
    assert detect_large_upload([proxy(0, size=99_000_000)]) == []
    [signal] = detect_large_upload([proxy(0, size=341_000_000)])
    assert signal.level == 12
    assert "341 MB" in signal.description


def test_archive_staging_needs_sudo() -> None:
    sudo = rule("5402", 3, ("sudo",))
    staged = ev(rule=sudo, command="/usr/bin/tar czf /tmp/a.tgz /srv", user="deploy")
    plain = ev(rule=rule("5501", 3), command="/usr/bin/tar czf /tmp/a.tgz /srv")
    harmless = ev(rule=sudo, command="/usr/bin/systemctl restart nginx")
    [signal] = detect_archive_staging([staged, plain, harmless])
    assert signal.event_ids == (staged.id,)


def test_cryptomining_from_pool_port_or_command_line() -> None:
    events = [
        proxy(0, domain="pool.example", url="pool.example:3333"),
        ev(5, command="/tmp/kworkerd -B --donate-level 0"),
        proxy(9, domain="www.example", url="www.example:443"),
    ]
    [signal] = detect_cryptomining(events)
    assert signal.count == 2


def test_persistence_detections() -> None:
    fim = EventSource.FIM
    events = [
        ev(source=fim, path="/home/deploy/.ssh/authorized_keys"),
        ev(source=fim, path="/srv/app/uploads/thumb.php"),
        ev(source=fim, path="/srv/app/uploads/thumb.png"),
        ev(rule=rule("2832"), user="www-data"),
    ]
    found = {s.name: s.techniques for s in detect_persistence(events)}
    assert found == {
        "rules:ssh-key-added": ("T1098.004",),
        "rules:web-shell": ("T1505.003",),
        "rules:cron-persistence": ("T1053.003",),
    }


def test_repeated_alerts_collapse_into_bursts() -> None:
    noisy = [ev(10 * i, rule=rule(), entities=(IP,)) for i in range(11)]
    later = ev(3600, rule=rule(), entities=(IP,))
    low = ev(5, rule=rule("5501", 2))
    signals = alert_signals([*noisy, later, low], min_level=3)
    assert [s.count for s in signals] == [11, 1]
    assert signals[0].description.endswith("(x11)")


# --- correlation -------------------------------------------------------------------------------


def signals_of(*events: Event) -> list[Any]:
    return build_signals(list(events), min_alert_level=3)


def test_shared_entity_links_across_hosts_and_hours() -> None:
    a = ev(0, rule=rule("5712", 10), entities=(IP,))
    b = ev(6 * 3600, host="srv-web-01", rule=rule("31106", 6), entities=(IP,))
    [incident] = correlate(signals_of(a, b))
    assert incident.hosts == ("srv-ssh-01", "srv-web-01")
    assert any("ip:203.0.113.45" in why for why in incident.links)


def test_entity_window_and_host_gap_bound_the_links() -> None:
    a = ev(0, rule=rule("5712", 10), entities=(IP,))
    b = ev(30 * 3600, host="srv-web-01", rule=rule("31106", 6), entities=(IP,))
    c = ev(30 * 3600 + 60, host="srv-db-01", rule=rule("554", 5))
    incidents = correlate(signals_of(a, b, c), entity_window=timedelta(hours=24))
    assert len(incidents) == 3
    same_host = correlate(signals_of(ev(0, rule=rule()), ev(600, rule=rule("554"))))
    assert len(same_host) == 1
    no_host_links = correlate(
        signals_of(ev(0, rule=rule()), ev(600, rule=rule("554"))), host_gap=timedelta(0)
    )
    assert len(no_host_links) == 2


def test_long_signals_link_by_overlap_not_by_end_time() -> None:
    beacons = [proxy(60 * i) for i in range(20)]  # 19 minutes of beaconing
    cron = ev(30, rule=rule("2832"), user="www-data")
    [incident] = correlate(signals_of(*beacons, cron), host_gap=timedelta(minutes=5))
    assert {s.name for s in incident.signals} >= {"rules:beaconing", "wazuh:2832"}


def test_incidents_are_deterministic_and_ordered_by_kill_chain() -> None:
    events = [
        ev(0, rule=rule("5712", 10), entities=(IP,)),
        ev(5, source=EventSource.FIM, path="/home/deploy/.ssh/authorized_keys"),
        proxy(60, size=500_000_000),
    ]
    first = correlate(signals_of(*events))
    assert first == correlate(signals_of(*reversed(events)))
    [incident] = first
    assert incident.tactics == ("Persistence", "Privilege Escalation", "Exfiltration")
    assert incident.severity == "critical"


# --- the whole pipeline against the lab's ground truth -----------------------------------------


def lab_incidents() -> list[Incident]:
    settings = Settings()
    events = load_fixtures(ROOT / "tests" / "fixtures" / "wazuh", settings)
    return correlate(build_signals(events, settings.min_alert_level))


def ground_truth() -> dict[str, dict[str, Any]]:
    scenarios = (ROOT / "lab" / "replay" / "scenarios").glob("*.json")
    return {p.stem: json.loads(p.read_text())["ground_truth"] for p in scenarios}


def test_lab_story_becomes_one_incident_per_compromised_host() -> None:
    incidents = lab_incidents()
    assert [i.hosts for i in incidents] == [("srv-ssh-01",), ("srv-web-01",)] or [
        i.hosts for i in incidents
    ] == [("srv-web-01",), ("srv-ssh-01",)]
    assert all(i.severity == "critical" for i in incidents)


@pytest.mark.parametrize("host", ["srv-ssh-01", "srv-web-01"])
def test_lab_incidents_match_ground_truth(host: str) -> None:
    [incident] = [i for i in lab_incidents() if i.hosts == (host,)]
    truth = [t for t in ground_truth().values() if host in t["hosts"]]
    for kind, key in ((EntityKind.IP, "attacker_ips"), (EntityKind.DOMAIN, "attacker_domains")):
        expected = {v for t in truth for v in t.get(key, [])}
        assert expected <= set(incident.entities_of(kind)), key
    accounts = {a for t in truth for a in t["compromised_accounts"]}
    assert accounts <= set(incident.entities_of(EntityKind.USER))
    techniques = {tech for t in truth for tech in t["attack_techniques"]}
    recall = len(techniques & set(incident.techniques)) / len(techniques)
    assert recall >= 0.8, sorted(techniques - set(incident.techniques))
    # every signal cites real events
    assert all(s.event_ids for s in incident.signals)
