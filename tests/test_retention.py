"""Retention: an old incident leaves the data directory whole; the audit chain still verifies."""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from soc_assistant import retention
from soc_assistant.cases import Case, CaseStore
from soc_assistant.chat.threads import Threads
from soc_assistant.config import Settings
from soc_assistant.response.audit import PURGED, AuditLog

NOW = datetime.now(UTC)
LATER = NOW + timedelta(days=400)  # the purge runs then: what happened now is 400 days old


def _log(path: Path, key: bytes | None = b"k" * 32) -> AuditLog:
    return AuditLog(path, key=key)


def test_the_oldest_audit_entries_give_way_to_a_signed_anchor(tmp_path: Path) -> None:
    log = _log(tmp_path / "audit.jsonl")
    for n in range(3):
        log.append("alice", "decision", "INC-1", {"n": n})
    assert log.purge(NOW - timedelta(days=1)) == 0  # nothing old enough
    assert log.purge(LATER) == 3
    log.append("bob", "decision", "INC-2", {})
    check = log.verify()
    assert check.ok, check.problem
    assert check.entries == 4  # the chain goes on: the next entry follows the anchor
    (anchor, kept) = log.entries()
    assert anchor.event == PURGED
    assert anchor.data["removed"] == 3
    assert kept.prev == anchor.hash
    # A second purge counts what both removed.
    assert log.purge(LATER) == 1
    assert log.entries()[0].data["removed"] == 4
    assert log.verify().ok


@pytest.mark.parametrize("change", ["forged", "moved", "wrong key"])
def test_a_forged_or_moved_anchor_breaks_the_chain(tmp_path: Path, change: str) -> None:
    path = tmp_path / "audit.jsonl"
    log = _log(path)
    for n in range(3):
        log.append("alice", "decision", "INC-1", {"n": n})
    log.purge(LATER)
    log.append("bob", "decision", "INC-2", {})
    lines = path.read_text().splitlines()
    if change == "forged":  # someone hiding how much was cut
        anchor = json.loads(lines[0])
        anchor["data"]["removed"] = 1
        lines[0] = json.dumps(anchor)
    elif change == "moved":
        lines = [lines[1], lines[0]]
    path.write_text("\n".join(lines) + "\n")
    key = b"x" * 32 if change == "wrong key" else b"k" * 32
    check = _log(path, key).verify()
    assert not check.ok
    assert check.line == 1


def _settings(tmp_path: Path, **changes: object) -> Settings:
    values: dict[str, object] = {"data_dir": tmp_path, "retention_days": 365}
    return Settings(_env_file=None, **(values | changes))  # type: ignore[arg-type]


def _seed(tmp_path: Path) -> AuditLog:
    """INC-old: audit, case, report, snapshot, session, thread. INC-new: a case opened later."""
    log = _log(tmp_path / "audit.jsonl")
    log.append("alice", "decision", "INC-old", {})
    store = CaseStore(None, tmp_path / "cases.jsonl")
    for incident, opened in (("INC-old", NOW), ("INC-new", LATER - timedelta(days=10))):
        store.save(Case(id=f"CASE-{incident}", title="t", incident_id=incident, opened=opened))
    (tmp_path / "reports").mkdir()
    (tmp_path / "reports" / "INC-old.md").write_text("report")
    snapshots = tmp_path / "watch" / "incidents"
    snapshots.mkdir(parents=True)
    (snapshots / "INC-old.json").write_text("{}")
    with sqlite3.connect(tmp_path / "response.sqlite") as db:
        db.execute("CREATE TABLE checkpoints (thread_id TEXT, checkpoint_id TEXT)")
        db.execute("CREATE TABLE writes (thread_id TEXT, checkpoint_id TEXT)")
        for incident in ("INC-old", "INC-new"):
            db.execute("INSERT INTO checkpoints VALUES (?, '1')", (incident,))
            db.execute("INSERT INTO writes VALUES (?, '1')", (incident,))
    threads = Threads(tmp_path / "chat-threads.json")
    threads.set("INC-old", "R1")
    threads.set("INC-new", "R2")
    (tmp_path / "exports").mkdir()
    (tmp_path / "exports" / "subject-x.md").write_text("export")
    return log


def test_an_old_incident_leaves_whole_and_a_recent_one_stays(tmp_path: Path) -> None:
    log = _seed(tmp_path)
    settings = _settings(tmp_path)

    planned = retention.purge(settings, log, LATER)  # a dry run deletes nothing
    assert planned.incidents == ["INC-old"]
    assert (planned.cases, planned.reports, planned.snapshots, planned.sessions) == (1, 1, 1, 1)
    assert (tmp_path / "reports" / "INC-old.md").exists()

    done = retention.purge(settings, log, LATER, delete=True)
    assert done.incidents == ["INC-old"]
    assert [c.incident_id for c in CaseStore(None, tmp_path / "cases.jsonl").all()] == ["INC-new"]
    assert not (tmp_path / "reports" / "INC-old.md").exists()
    assert not (tmp_path / "watch" / "incidents" / "INC-old.json").exists()
    with sqlite3.connect(tmp_path / "response.sqlite") as db:
        for table in ("checkpoints", "writes"):
            rows = db.execute(f"SELECT thread_id FROM {table}").fetchall()
            assert rows == [("INC-new",)]
    assert Threads(tmp_path / "chat-threads.json").incidents() == ["INC-new"]
    assert done.exports == 1  # a subject's export is personal data too
    assert not (tmp_path / "exports" / "subject-x.md").exists()
    # The log says a purge ran, with counts, never what it removed.
    entry = log.entries()[-1]
    assert entry.event == retention.EVENT
    assert entry.data["incidents"] == 1
    assert "INC-old" not in json.dumps(entry.data)
    assert retention.purge(settings, log, LATER, delete=True).nothing  # idempotent


def test_the_audit_log_has_its_own_period(tmp_path: Path) -> None:
    log = _seed(tmp_path)
    kept = retention.purge(_settings(tmp_path), log, LATER, delete=True)
    assert kept.audit_entries == 0  # no audit period: the evidence stays
    assert log.entries()[0].event == "decision"
    cut = retention.purge(
        _settings(tmp_path, audit_retention_days=30), log, LATER + timedelta(days=1), delete=True
    )
    assert cut.audit_entries >= 1
    assert log.entries()[0].event == PURGED
    assert log.verify().ok


def test_production_wants_a_retention_period(tmp_path: Path) -> None:
    s = Settings(_env_file=None, mode="production", data_dir=tmp_path / "none")
    assert any("SOCA_RETENTION_DAYS is not set" in p for p in s.production_problems())
