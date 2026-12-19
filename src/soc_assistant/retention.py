"""Retention: what socassist keeps about an incident is deleted once the incident is old enough.

Everything in the data directory names people (accounts, addresses, what they did): the GDPR
wants it kept no longer than needed, for a period the organisation decides
(``SOCA_RETENTION_DAYS``). An incident expires when its **last activity** (the latest audit entry
about it, its case opened or closed, its snapshot) is older than that period; then everything
socassist holds about it goes, together:

* its case (``cases.jsonl``), its report (``reports/``), its response session
  (``response.sqlite``), its watch snapshot, its war-room thread mapping (the watch forgets
  the incidents it tracks after the same period, in its own state);
* evaluation outputs (``eval/``) and data subjects' exports (``exports/``) older than the
  period.

The audit log has its own period (``SOCA_AUDIT_RETENTION_DAYS``, often longer: it is the
evidence of what was decided), and loses its oldest entries behind an anchor
(``AuditLog.purge``). What stays outside socassist is said in the deployment guide: Mattermost
keeps the threads, Wazuh keeps the events, each with its own retention.

``purge`` is idempotent, and only says what it would do unless asked to delete.
"""

from __future__ import annotations

import fcntl
import os
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path

from pydantic import BaseModel, Field

from soc_assistant.cases import Case
from soc_assistant.chat.threads import Threads
from soc_assistant.config import Settings
from soc_assistant.response.audit import PURGED, AuditLog
from soc_assistant.watch import snapshot_path

EVENT = "retention.purge"


class Purge(BaseModel):
    cutoff: datetime | None = None
    audit_cutoff: datetime | None = None
    incidents: list[str] = Field(default_factory=list)  # expired, everything about them goes
    cases: int = 0
    reports: int = 0
    sessions: int = 0
    snapshots: int = 0
    threads: int = 0
    evals: int = 0
    exports: int = 0
    audit_entries: int = 0

    @property
    def nothing(self) -> bool:
        return not (self.incidents or self.evals or self.exports or self.audit_entries)


def _cases(path: Path) -> list[Case]:
    if not path.exists():
        return []
    return [Case.model_validate_json(x) for x in path.read_text("utf-8").splitlines() if x.strip()]


@contextmanager
def _locked(path: Path) -> Iterator[None]:
    """The case store's lock (``CaseStore.save`` takes it too): no append lost to a rewrite."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.with_suffix(".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(lock, fcntl.LOCK_UN)


def last_activity(settings: Settings, log: AuditLog) -> dict[str, datetime]:
    """Each incident's latest trace in the data directory."""
    latest: dict[str, datetime] = {}

    def seen(incident_id: str | None, when: datetime) -> None:
        if incident_id and (incident_id not in latest or when > latest[incident_id]):
            latest[incident_id] = when

    for entry in log.entries():
        if entry.event != PURGED:
            seen(entry.incident_id, datetime.fromisoformat(entry.time))
    for case in _cases(settings.data_dir / "cases.jsonl"):
        seen(case.incident_id, case.closed or case.opened)
    snapshots = settings.data_dir / "watch" / "incidents"
    if snapshots.is_dir():
        for file in snapshots.glob("*.json"):
            seen(file.stem, datetime.fromtimestamp(file.stat().st_mtime).astimezone())
    return latest


def purge(settings: Settings, log: AuditLog, now: datetime, delete: bool = False) -> Purge:
    """What the retention periods remove; removed only with ``delete``."""
    result = Purge()
    if settings.retention_days:
        result.cutoff = now - timedelta(days=settings.retention_days)
        expired = sorted(
            i for i, when in last_activity(settings, log).items() if when < result.cutoff
        )
        # Only those with something left: the audit log keeps naming an incident long after
        # its data went, and would make it "expire" again every day.
        result.incidents = sorted(_incidents(settings, set(expired), result, delete))
        result.evals = _old_files(settings.data_dir / "eval", result.cutoff, delete)
        result.exports = _old_files(settings.data_dir / "exports", result.cutoff, delete)
    if settings.audit_retention_days:
        result.audit_cutoff = now - timedelta(days=settings.audit_retention_days)
        if delete:
            result.audit_entries = log.purge(result.audit_cutoff)
        else:
            result.audit_entries = sum(
                1
                for e in log.entries()
                if e.event != PURGED and datetime.fromisoformat(e.time) < result.audit_cutoff
            )
    if delete and not result.nothing:
        log.append("assistant", EVENT, None, _summary(result))
    return result


def _summary(result: Purge) -> dict[str, object]:
    """What the audit log keeps of a purge: counts, never what was removed."""
    return result.model_dump(mode="json", exclude={"incidents"}) | {
        "incidents": len(result.incidents)
    }


def _incidents(settings: Settings, expired: set[str], result: Purge, delete: bool) -> set[str]:
    """Counts (and with ``delete`` removes) what is kept about these incidents; returns those
    that still had something."""
    data = settings.data_dir
    found: set[str] = set()
    # Cases
    path = data / "cases.jsonl"
    with _locked(path):
        cases = _cases(path)
        kept = [c for c in cases if c.incident_id not in expired]
        result.cases = len({c.id for c in cases} - {c.id for c in kept})
        found |= {str(c.incident_id) for c in cases if c.incident_id in expired}
        if delete and len(kept) != len(cases):
            tmp = path.with_suffix(".tmp")
            tmp.write_text("".join(c.model_dump_json() + "\n" for c in kept), encoding="utf-8")
            os.replace(tmp, path)
    # Reports and snapshots
    for incident_id in expired:
        for file, counter in (
            (data / "reports" / f"{incident_id}.md", "reports"),
            (snapshot_path(data, incident_id), "snapshots"),
        ):
            if file.exists():
                found.add(incident_id)
                setattr(result, counter, getattr(result, counter) + 1)
                if delete:
                    file.unlink()
    # Response sessions
    db = data / "response.sqlite"
    if db.exists() and expired:
        with sqlite3.connect(db, timeout=30) as conn:
            marks = ",".join("?" * len(expired))
            ids = sorted(expired)
            tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master")}
            if "checkpoints" in tables:
                sessions = {
                    row[0]
                    for row in conn.execute(
                        "SELECT DISTINCT thread_id FROM checkpoints "  # noqa: S608
                        f"WHERE thread_id IN ({marks})",
                        ids,
                    )
                }
                result.sessions = len(sessions)
                found |= sessions
                if delete:
                    for table in ("checkpoints", "writes"):
                        if table in tables:
                            conn.execute(
                                f"DELETE FROM {table} WHERE thread_id IN ({marks})",  # noqa: S608
                                ids,
                            )
        if delete and result.sessions:
            with sqlite3.connect(db) as conn:
                conn.execute("VACUUM")  # deleted rows would otherwise stay in the file
    # War-room thread mapping
    threads = Threads(data / "chat-threads.json")
    gone = expired & set(threads.incidents())
    result.threads = len(gone)
    found |= gone
    if delete and gone:
        threads.remove(gone)
    return found


def _old_files(directory: Path, cutoff: datetime, delete: bool) -> int:
    if not directory.is_dir():
        return 0
    old = [
        f
        for f in directory.rglob("*")
        if f.is_file() and datetime.fromtimestamp(f.stat().st_mtime).astimezone() < cutoff
    ]
    if delete:
        for f in old:
            f.unlink()
    return len(old)
