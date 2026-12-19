"""socassist watch (ADR 0011): incremental reads, stable incidents, noise, budget, restarts."""

from __future__ import annotations

import json
import threading
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from soc_assistant.chat.cards import growth_text, noise_text
from soc_assistant.config import Settings
from soc_assistant.correlation import Incident, correlate
from soc_assistant.detection import build_signals
from soc_assistant.ingest import Entity, EntityKind, Event, load_fixtures
from soc_assistant.ingest.wazuh import Normaliser, read_jsonl
from soc_assistant.intel.enrich import enrich
from soc_assistant.intel.models import IntelHit, Verdict
from soc_assistant.pipeline import Detection, detect
from soc_assistant.response.audit import AuditLog
from soc_assistant.watch import (
    FAILED_AUTH,
    IntelCache,
    NoiseTally,
    StateStore,
    Watcher,
    is_noise,
    read_snapshot,
    write_snapshot,
)
from tests.test_chat_server import FakeChat
from tests.test_cli import runner
from tests.test_detection_correlation import ev, rule
from tests.test_guardrails import step
from tests.test_policy import one
from tests.test_triage import honeytoken_incident

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures" / "wazuh"
FAILED = ("syslog", "sshd", "authentication_failed", "invalid_login")


def settings(tmp_path: Path, **overrides: Any) -> Settings:
    return Settings(_env_file=None, data_dir=tmp_path / "data", **overrides)


def scenario(name: str, s: Settings) -> list[Event]:
    normaliser = Normaliser(s.internal_networks, trusted_networks=s.trusted_sources)
    paths = sorted(FIXTURES.glob(f"{name}.*.jsonl"))
    by_id: dict[str, Event] = {}
    for doc in read_jsonl(paths):
        event = normaliser.normalise(doc)
        if event.id not in by_id or event.rule is not None:
            by_id[event.id] = event
    return sorted(by_id.values(), key=lambda e: (e.time, e.id))


class Clock:
    def __init__(self, start: datetime) -> None:
        self.now = start

    def __call__(self) -> datetime:
        return self.now


class Source:
    """The indexer: hands out the events whose time falls in the window asked for."""

    def __init__(self, events: Iterable[Event]) -> None:
        self.events = list(events)
        self.calls: list[tuple[datetime, datetime]] = []

    def __call__(self, since: datetime, until: datetime) -> list[Event]:
        self.calls.append((since, until))
        return [e for e in self.events if since <= e.time <= until]


class Sink:
    def __init__(self, fail: int = 0) -> None:
        self.triaged: list[Incident] = []
        self.retriaged: list[str] = []
        self.growths: list[Any] = []
        self.merges: list[tuple[str, str]] = []
        self.noises: list[tuple[str, NoiseTally]] = []
        self.fail = fail

    def triage(self, incident: Incident, events: Mapping[str, Event]) -> None:
        if self.fail:
            self.fail -= 1
            raise RuntimeError("model unreachable")
        self.triaged.append(incident)

    def retriage(self, incident: Incident, events: Mapping[str, Event]) -> None:
        self.retriaged.append(incident.id)

    def grown(self, growth: Any, incident: Incident | None) -> None:
        self.growths.append(growth)

    def merged(self, absorbed: str, kept: str) -> None:
        self.merges.append((absorbed, kept))

    def noise(self, host: str, tally: NoiseTally, since: datetime | None) -> None:
        self.noises.append((host, tally.model_copy(deep=True)))


def watcher(
    s: Settings, events: Iterable[Event], clock: Clock, sink: Sink | None = None, **kw: Any
) -> tuple[Watcher, Source, Sink]:
    source, sink = Source(events), sink or Sink()

    def correlate_(window: list[Event]) -> Detection:
        return detect(window, s, intel=False)

    return (
        Watcher(s, StateStore(s.data_dir / "watch"), source, correlate_, sink, clock, **kw),
        (source),
        sink,
    )


def run_through(w: Watcher, clock: Clock, events: list[Event], step_s: float = 60) -> None:
    clock.now = events[0].time
    end = events[-1].time + timedelta(seconds=step_s)
    while clock.now <= end:
        w.cycle()
        clock.now += timedelta(seconds=step_s)


# --- Incremental reads give the batch result ----------------------------------------------------


def test_minute_by_minute_reads_end_with_the_incidents_of_one_batch_read(tmp_path: Path) -> None:
    s = settings(tmp_path, watch_max_triages_per_hour=100)
    events = load_fixtures(FIXTURES, s)
    clock = Clock(events[0].time)
    w, _, sink = watcher(s, events, clock)
    run_through(w, clock, events, step_s=300)

    batch = detect(events, s, intel=False).incidents
    tracked = [t for t in w.state.tracked.values() if t.status != "merged"]
    assert sorted(sorted(t.event_ids) for t in tracked) == sorted(
        sorted(i.event_ids) for i in batch
    )
    # every incident worth a human got exactly one thread, whatever the reads in between
    wanted = {t.id for t in tracked if t.status == "triaged"}
    assert len(sink.triaged) == len({i.id for i in sink.triaged}) == len(wanted)


def test_reads_resume_from_the_cursor_with_an_overlap(tmp_path: Path) -> None:
    s = settings(tmp_path, watch_overlap_s=120)
    start = datetime(2026, 12, 17, 12, 0, tzinfo=UTC)
    clock = Clock(start)
    w, source, _ = watcher(s, [], clock)
    w.cycle()
    clock.now += timedelta(minutes=1)
    w.cycle()
    assert source.calls[0] == (start - timedelta(hours=24), start)  # the window, once
    assert source.calls[1] == (start - timedelta(minutes=2), clock.now)


# --- An incident that grows keeps its id and its thread ---------------------------------------


def test_a_brute_force_is_noise_until_it_succeeds(tmp_path: Path) -> None:
    s = settings(tmp_path)
    events = scenario("ssh-bruteforce-ato", s)
    # the first alert that is not a failed login: 40112, "Accepted password" after failures
    success = next(
        i for i, e in enumerate(events) if e.rule and not FAILED_AUTH.intersection(e.rule.groups)
    )
    assert events[success].rule.id == "40112"  # type: ignore[union-attr]
    clock = Clock(events[0].time)
    w, _, sink = watcher(s, events[:success], clock)
    run_through(w, clock, events[:success])
    assert sink.triaged == []
    assert {t.status for t in w.state.tracked.values()} == {"noise"}
    host, tally = sink.noises[0]
    assert host == "srv-ssh-01"
    assert "203.0.113.45" in tally.sources

    noise_id = next(iter(w.state.tracked))
    w.fetch = Source(events)  # the attacker logs in, then acts
    run_through(w, clock, events)
    assert [i.id for i in sink.triaged] == [noise_id]  # promoted: same id, its own thread now
    assert w.state.tracked[noise_id].status == "triaged"


def test_growth_after_the_triage_is_reported_and_triggers_a_new_triage_if_worse(
    tmp_path: Path,
) -> None:
    s = settings(tmp_path)
    ip = Entity(kind=EntityKind.IP, value="203.0.113.9")
    login = ev(0, rule=rule("5715", 3, ("authentication_success",)), entities=(ip,))
    key = ev(30, rule=rule("554", 7), entities=(ip,))
    miner = ev(400, rule=rule("100110", 12), entities=(ip,))
    clock = Clock(login.time)
    w, _, sink = watcher(s, [login, key, miner], clock)
    clock.now = key.time + timedelta(seconds=1)
    w.cycle()
    assert len(sink.triaged) == 1
    first = sink.triaged[0].id
    clock.now = miner.time + timedelta(seconds=1)
    w.cycle()
    assert [g.id for g in sink.growths] == [first]
    assert sink.growths[0].new_events == 1
    assert sink.growths[0].severity_to != sink.growths[0].severity_from
    assert sink.retriaged == [first]
    assert len(sink.triaged) == 1  # no second thread


def test_two_tracked_incidents_that_merge_keep_the_older_id(tmp_path: Path) -> None:
    s = settings(tmp_path, host_gap_min=0)
    ip = Entity(kind=EntityKind.IP, value="203.0.113.9")
    user = Entity(kind=EntityKind.USER, value="deploy")
    a = ev(0, host="web", rule=rule("31106", 12), entities=(ip,))
    b = ev(10, host="db", rule=rule("5402", 10), entities=(user,))
    both = ev(20, host="db", rule=rule("5715", 10), entities=(ip, user))
    clock = Clock(b.time + timedelta(seconds=1))
    w, _, sink = watcher(s, [a, b, both], clock)
    w.cycle()
    first, second = sorted(w.state.tracked.values(), key=lambda t: t.seen)
    clock.now = both.time + timedelta(seconds=1)
    w.cycle()
    assert sink.merges == [(second.id, first.id)]
    assert w.state.tracked[second.id].merged_into == first.id


# --- Budget, failures, restarts, dry run ---------------------------------------------------------


def _two_incidents() -> list[Event]:
    return [
        ev(
            0,
            host="a",
            rule=rule("100110", 12),
            entities=(Entity(kind=EntityKind.USER, value="x"),),
        ),
        ev(
            5,
            host="b",
            rule=rule("100110", 12),
            entities=(Entity(kind=EntityKind.USER, value="y"),),
        ),
    ]


def test_the_triage_budget_holds_the_rest_most_severe_first(tmp_path: Path) -> None:
    s = settings(tmp_path, watch_max_triages_per_hour=1)
    events = _two_incidents()
    clock = Clock(events[-1].time + timedelta(seconds=1))
    w, _, sink = watcher(s, events, clock)
    report = w.cycle()
    assert (report.triaged, report.queued) == (1, 1)
    clock.now += timedelta(minutes=30)
    assert w.cycle().triaged == 0
    clock.now += timedelta(minutes=31)
    assert w.cycle().triaged == 1
    assert len(sink.triaged) == 2


def test_a_failed_triage_stays_queued_and_is_retried(tmp_path: Path) -> None:
    s = settings(tmp_path)
    events = _two_incidents()
    clock = Clock(events[-1].time + timedelta(seconds=1))
    w, _, _ = watcher(s, events, clock, sink=Sink(fail=1))
    report = w.cycle()
    assert report.triaged == 0
    assert report.queued == 2
    assert "model unreachable" in report.errors[0]
    clock.now += timedelta(minutes=1)
    assert w.cycle().triaged == 2


def test_a_restart_posts_nothing_twice(tmp_path: Path) -> None:
    s = settings(tmp_path)
    events = _two_incidents()
    clock = Clock(events[-1].time + timedelta(seconds=1))
    _, _, sink = watcher(s, events, clock)
    first, _, _ = watcher(s, events, clock, sink=sink)
    first.cycle()
    clock.now += timedelta(minutes=5)
    again, source, _ = watcher(s, events, clock, sink=sink)  # a new process, same .data
    again.cycle()
    assert len(sink.triaged) == 2
    assert source.calls[0][0] == clock.now - timedelta(hours=24)  # the window is read again


def test_a_dry_run_keeps_no_state(tmp_path: Path) -> None:
    s = settings(tmp_path)
    events = _two_incidents()
    clock = Clock(events[-1].time + timedelta(seconds=1))
    w, _, _ = watcher(s, events, clock, persist=False)
    w.cycle()
    assert not (s.data_dir / "watch" / "state.json").exists()


# --- Noise, trusted sources ----------------------------------------------------------------------


def test_noise_is_failed_authentication_only() -> None:
    fail = ev(0, rule=rule("5710", 5, FAILED))
    ok = ev(1, rule=rule("5715", 3, ("authentication_success",)))
    signals = build_signals([fail], 3)
    only_fail = correlate(signals)[0]
    assert is_noise(only_fail, {fail.id: fail})
    mixed = correlate(build_signals([fail, ok], 3))[0]
    assert not is_noise(mixed, {fail.id: fail, ok.id: ok})


def test_a_trusted_source_is_ours_but_still_a_separate_actor(tmp_path: Path) -> None:
    s = settings(tmp_path, trusted_sources=["198.51.100.0/24"])
    normaliser = Normaliser(s.internal_networks, trusted_networks=s.trusted_sources)
    assert not normaliser.is_external("198.51.100.7")
    assert normaliser.is_trusted("198.51.100.7")
    attacker = Entity(kind=EntityKind.IP, value="203.0.113.45")
    brute = ev(0, rule=rule("5712", 10, FAILED), entities=(attacker,), src_ip="203.0.113.45")
    admin = ev(60, rule=rule("5402", 3), src_ip="198.51.100.7", trusted_src=True, user="ops")
    incidents = correlate(build_signals([brute, admin], 3))
    assert len(incidents) == 2  # same host, a minute apart, but not the same person


def test_a_trusted_source_is_never_blocked(tmp_path: Path) -> None:
    s = settings(tmp_path, trusted_sources=["198.51.100.0/24"])
    incident = honeytoken_incident()
    inside = incident.model_copy(
        update={
            "entities": frozenset(
                {*incident.entities, Entity(kind=EntityKind.IP, value="198.51.100.7")}
            )
        }
    )
    result = one(step(target="ip:198.51.100.7", action="Block 198.51.100.7"), inside, s)
    assert result.decision == "deny"
    assert "SOCA_TRUSTED_SOURCES" in result.reasons[0]


def test_a_bad_trusted_source_is_refused_at_start_up() -> None:
    with pytest.raises(ValueError, match="does not appear to be an IPv4 or IPv6 network"):
        Settings(_env_file=None, trusted_sources=["not-a-network"])


# --- Intelligence cache, snapshots, posts, shared files -------------------------------------------


class Counting:
    name, external = "remote", True

    def __init__(self) -> None:
        self.calls = 0

    def supports(self, entity: Entity) -> bool:
        return entity.kind is EntityKind.IP

    def lookup(self, entity: Entity) -> IntelHit | None:
        self.calls += 1
        return IntelHit(indicator=entity, source="remote", verdict=Verdict.MALICIOUS, detail="seen")


def test_an_external_source_is_asked_once_per_indicator_across_cycles() -> None:
    remote = Counting()
    cache = IntelCache([remote])
    ip = Entity(kind=EntityKind.IP, value="93.184.216.34")  # public: reserved ones never leave
    incidents = correlate(build_signals([ev(0, rule=rule("5712", 10), entities=(ip,))], 3))
    for _ in range(3):
        enriched, report = enrich(incidents, cache.providers(), max_external=5)
    assert remote.calls == 1
    assert report.external_lookups == 0  # the last two runs sent nothing out
    assert enriched[0].intel[0].verdict is Verdict.MALICIOUS


def test_a_snapshot_round_trips_and_rejects_paths(tmp_path: Path) -> None:
    s = settings(tmp_path)
    events = scenario("ssh-bruteforce-ato", s)
    detection = detect(events, s, intel=False)
    incident = detection.incidents[0]
    write_snapshot(s.data_dir, incident, detection.events_by_id)
    found = read_snapshot(s.data_dir, incident.id)
    assert found is not None
    assert found[0] == incident
    assert set(found[1]) == set(incident.event_ids)
    assert read_snapshot(s.data_dir, "INC-../../etc/passwd") is None
    assert read_snapshot(s.data_dir, "noise:srv-ssh-01") is None


def test_watch_posts_escape_what_attackers_control() -> None:
    text = noise_text(
        "vps", 3, {"203.0.113.45": 3}, ["INC-1 low: [click](http://evil.example) @channel"], "now"
    )
    assert "203\\[.\\]0\\[.\\]113\\[.\\]45" in text  # defanged, then escaped
    assert "@\u200bchannel" in text
    assert "](http" not in text
    update = growth_text("INC-1", 2, ["@all look at http://x.example"], "medium", "high", [])
    assert "@\u200ball" in update
    assert "http:" not in update
    assert "**high**" in update


def test_two_writers_never_fork_the_audit_chain(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "audit.jsonl")

    def write(who: str) -> None:
        for n in range(25):
            log.append(who, "watch.cycle", None, {"n": n})

    workers = [threading.Thread(target=write, args=(w,)) for w in ("watch", "serve")]
    for t in workers:
        t.start()
    for t in workers:
        t.join()
    assert len(log.entries()) == 50
    assert log.verify().ok


# --- The command, with a fake indexer, model and war room -----------------------------------------


class _WarRoom(FakeChat):
    def __init__(self, *_: object) -> None:
        super().__init__(set())

    def __enter__(self) -> _WarRoom:
        return self

    def __exit__(self, *_: object) -> None:
        return None

    def permalink(self, post_id: str) -> str:
        return f"https://chat/{post_id}"


def _live_fixtures(s: Settings) -> list[Event]:
    """The recordings, moved to the last hour: the watch keeps a window that ends now."""
    events = load_fixtures(FIXTURES, s)
    shift = datetime.now(UTC) - timedelta(minutes=30) - events[-1].time
    return [e.model_copy(update={"time": e.time + shift}) for e in events]


def test_the_command_opens_threads_that_chat_serve_can_answer(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from soc_assistant import cli
    from soc_assistant.chat import Threads
    from soc_assistant.config import get_settings
    from tests.test_cli import _offline

    _offline(monkeypatch, tmp_path)
    s = get_settings()
    events = _live_fixtures(s)
    room = _WarRoom()
    monkeypatch.setattr(cli, "_indexer_fetch", lambda _s: lambda since, until: events)
    monkeypatch.setattr(cli, "Mattermost", lambda *_: room)

    dry = runner.invoke(cli.app, ["watch", "--dry-run", "--once"])
    assert dry.exit_code == 0, dry.output
    assert "would triage and open a thread" in dry.output
    assert room.posts == []
    assert not (s.data_dir / "watch" / "state.json").exists()

    real = runner.invoke(cli.app, ["watch", "--once"])
    get_settings.cache_clear()
    assert real.exit_code == 0, real.output
    threads = Threads(s.data_dir / "chat-threads.json")
    opened = [i for i in threads.incidents() if i.startswith("INC-")]
    assert opened
    assert all(read_snapshot(s.data_dir, i) for i in opened)
    roots = [p for p in room.posts if p["root_id"] is None]
    assert len(roots) == len(threads.incidents())
    # chat serve, started later and with no detection of its own, still finds them
    with cli._sessions(s, None) as open_session, open_session(opened[0]) as session:
        assert session.state()["triage"]  # the watch's triage, not a new one

    again = runner.invoke(cli.app, ["watch", "--once"])
    assert again.exit_code == 0, again.output
    assert len([p for p in room.posts if p["root_id"] is None]) == len(roots)  # nothing twice
    healthy = runner.invoke(cli.app, ["health", "--json"])
    assert healthy.exit_code == 0, healthy.output  # the run beat, with no problem
    assert json.loads(healthy.output)["services"]["watch"]["status"] == "ok"


def test_the_noise_thread_is_opened_once_then_replied_to(tmp_path: Path) -> None:
    from soc_assistant.chat import Threads
    from soc_assistant.cli import _WarRoomSink

    s = settings(tmp_path)
    room = _WarRoom()
    threads = Threads(tmp_path / "threads.json")
    sink = _WarRoomSink(s, room, threads, open_session=None)  # type: ignore[arg-type]
    tally = NoiseTally(events=4, sources={"203.0.113.45": 4})
    sink.noise("vps", tally, None)
    sink.noise("vps", tally, datetime(2026, 12, 17, 18, 0, tzinfo=UTC))
    assert [p["root_id"] for p in room.posts] == [None, "P1"]
    assert threads.get("noise:vps") == "P1"
    assert "since 2026-12-17 18:00 UTC" in room.posts[1]["message"]


def test_an_incident_that_becomes_serious_mentions_the_team(tmp_path: Path) -> None:
    from soc_assistant.chat import Threads
    from soc_assistant.cli import _WarRoomSink
    from soc_assistant.watch import Growth
    from tests.test_triage import honeytoken_incident

    s = settings(tmp_path)
    room = _WarRoom()
    threads = Threads(tmp_path / "threads.json")
    incident = honeytoken_incident()  # critical
    threads.set(incident.id, "ROOT")
    sink = _WarRoomSink(s, room, threads, open_session=None)  # type: ignore[arg-type]
    grew = Growth(
        id=incident.id, new_signals=[], new_events=2, severity_from="medium", severity_to="critical"
    )
    sink.grown(grew, incident)
    assert room.posts[-1]["message"].startswith(f"@channel 🔴 {incident.id} is now **critical**")
    assert room.posts[-1]["root_id"] == "ROOT"
    sink.grown(grew.model_copy(update={"severity_from": "high"}), incident)
    assert room.posts[-1]["message"].startswith("**Update**")  # told already: no new mention
