"""Health of the long-running services, for the company's monitoring.

Each service (``watch``, ``chat serve``) writes a small **heartbeat** file at every round,
``<data dir>/health/<service>.json``: when it beat, when it expects to beat again, and what is
wrong if anything is. ``socassist health`` reads those files and judges them:

* ``ok``: beat recently, nothing wrong;
* ``degraded``: alive but something it needs is failing (the indexer, the war room, the model);
* ``stale``: no beat for three intervals: hung, or killed without a word;
* ``stopped``: it said goodbye (a clean stop, an update).

The exit code follows the Nagios plugin convention (0 OK, 1 WARNING, 2 CRITICAL, 3 UNKNOWN)
that Nagios, Icinga, Zabbix, Centreon and Checkmk all run, and ``--json`` gives the same for
anything else. A file, not a port: a check needs no network access to the service, and the
heartbeat says what a port cannot (the indexer is down, not the service). The problems are
short and never carry log content: the file is read by monitoring, not by analysts.
"""

from __future__ import annotations

import os
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Literal

from pydantic import BaseModel

Status = Literal["ok", "degraded", "stale", "stopped", "missing"]
SERVICES = ("watch", "chat")
PROBLEM_CHARS = 200
_EXIT = {"ok": 0, "degraded": 1, "stopped": 2, "stale": 2, "missing": 2}


def _now() -> datetime:
    return datetime.now(UTC)


class Beat(BaseModel):
    service: str
    pid: int
    started: datetime
    beat: datetime
    every_s: float  # the next beat is due within this
    problems: list[str] = []
    last_ok: datetime | None = None
    stopped: bool = False


class Verdict(BaseModel):
    service: str
    status: Status
    detail: str
    beat: Beat | None = None


class Heart:
    """One service's heartbeat file. Writing never raises: monitoring must not stop the work."""

    def __init__(self, data_dir: Path, service: str, clock: Callable[[], datetime] = _now):
        self.path = data_dir / "health" / f"{service}.json"
        self.clock = clock
        now = clock()
        self.state = Beat(service=service, pid=os.getpid(), started=now, beat=now, every_s=0)

    def beat(self, every_s: float, problems: list[str] | None = None) -> None:
        now = self.clock()
        cut = [p[:PROBLEM_CHARS] for p in (problems or [])][:5]
        self.state = self.state.model_copy(
            update={
                "beat": now,
                "every_s": every_s,
                "problems": cut,
                "last_ok": self.state.last_ok if cut else now,
                "stopped": False,
            }
        )
        self._write()

    def stop(self) -> None:
        self.state = self.state.model_copy(update={"beat": self.clock(), "stopped": True})
        self._write()

    def _write(self) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(self.state.model_dump_json(indent=1))
            tmp.chmod(0o640)  # the monitoring agent may read it through the group
            os.replace(tmp, self.path)
        except OSError:
            pass


def judge(data_dir: Path, service: str, now: datetime) -> Verdict:
    path = data_dir / "health" / f"{service}.json"
    if not path.exists():
        return Verdict(service=service, status="missing", detail="has never reported")
    try:
        beat = Beat.model_validate_json(path.read_text())
    except (OSError, ValueError) as exc:
        return Verdict(service=service, status="missing", detail=f"unreadable heartbeat: {exc}")
    ago = (now - beat.beat).total_seconds()
    if beat.stopped:
        return Verdict(service=service, status="stopped", detail=f"stopped {_ago(ago)}", beat=beat)
    allowed = max(3 * beat.every_s, beat.every_s + 60)
    if ago > allowed:
        return Verdict(
            service=service,
            status="stale",
            detail=f"no heartbeat for {_ago(ago)} (expected every {beat.every_s:.0f} s)",
            beat=beat,
        )
    if beat.problems:
        since = f", last fine {_ago((now - beat.last_ok).total_seconds())}" if beat.last_ok else ""
        return Verdict(
            service=service,
            status="degraded",
            detail="; ".join(beat.problems) + since,
            beat=beat,
        )
    return Verdict(service=service, status="ok", detail=f"beat {_ago(ago)}", beat=beat)


def overall(verdicts: list[Verdict]) -> int:
    """The Nagios exit code: the worst service decides."""
    return max((_EXIT[v.status] for v in verdicts), default=3)


def _ago(seconds: float) -> str:
    if seconds < 120:
        return f"{seconds:.0f} s ago"
    delta = timedelta(seconds=int(seconds))
    return f"{delta} ago" if delta < timedelta(days=1) else f"{delta.days} days ago"
