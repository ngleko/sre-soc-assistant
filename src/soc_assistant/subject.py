"""A data subject's request: everything socassist holds about one person, gathered for the DPO.

The GDPR gives a person the right to know what is kept about them (art. 15). In a SOC that person
is often a user whose account or address appears in an incident, and sometimes an analyst, named
in the audit log for every decision they took. ``socassist subject export VALUE`` looks for an
account name, an address, an e-mail address or an analyst's name in every store of the data
directory and writes what it found, with where it was, to a file only the service account can
read:

* the audit log: entries whose author is the person, and entries whose content names them;
* cases, post-incident reports, the watch's incident snapshots (log lines);
* response sessions, by incident (their content is a serialised state, not shown whole).

A value matches as a whole word, case ignored (``al`` does not find ``alice``, ``10.0.0.1`` does
not find ``10.0.0.12``). The export is the DPO's working copy: it says what to look at, and that
Wazuh and Mattermost hold their own copies. Erasure is not offered: the audit log is evidence,
and its retention period (``socassist purge``) is how its personal data ends.
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from soc_assistant.cases import Case
from soc_assistant.config import Settings
from soc_assistant.response.audit import AuditLog

EVENT = "subject.export"
EXCERPT = 240  # characters around each mention
PER_FILE = 50  # mentions listed per report or snapshot; the count says if there are more


class Found(BaseModel):
    source: str  # audit, case, report, snapshot, session
    where: str  # seq 12, CASE-…, reports/INC-….md:40, …
    incident_id: str | None = None
    time: str | None = None
    role: str = "named"  # "author" when the person took the decision
    text: str = ""


class Export(BaseModel):
    subject_sha256: str  # what the audit log keeps of the request: never the value itself
    generated: str
    found: list[Found]
    more: dict[str, int] = {}  # mentions not listed, per file

    @property
    def incidents(self) -> list[str]:
        return sorted({f.incident_id for f in self.found if f.incident_id})


def matcher(value: str) -> re.Pattern[str]:
    """The value as a whole word: not inside a longer name, address or number."""
    return re.compile(rf"(?<![\w.@-]){re.escape(value.strip())}(?![\w@-]|\.\w)", re.IGNORECASE)


def _excerpt(text: str, match: re.Match[str]) -> str:
    start = max(0, match.start() - EXCERPT // 2)
    piece = text[start : start + EXCERPT].replace("\n", " ")
    return ("…" if start else "") + piece + ("…" if start + EXCERPT < len(text) else "")


def gather(settings: Settings, log: AuditLog, value: str, now: datetime) -> Export:
    if len(value.strip()) < 3:
        raise ValueError("give at least 3 characters: a shorter value matches too much")
    pattern = matcher(value)
    data = settings.data_dir
    found: list[Found] = []
    more: dict[str, int] = {}

    for e in log.entries():
        text = json.dumps(e.data, ensure_ascii=False)
        author = bool(pattern.fullmatch(e.actor))
        hit = pattern.search(text)
        if author or hit:
            found.append(
                Found(
                    source="audit",
                    where=f"seq {e.seq}",
                    incident_id=e.incident_id,
                    time=e.time,
                    role="author" if author else "named",
                    text=f"{e.event}: " + (_excerpt(text, hit) if hit else text[:EXCERPT]),
                )
            )

    cases_path = data / "cases.jsonl"
    if cases_path.exists():
        latest: dict[str, Case] = {}
        for line in cases_path.read_text("utf-8").splitlines():
            if line.strip():
                case = Case.model_validate_json(line)
                latest[case.id] = case  # the last version is the one kept
        for case in latest.values():
            text = case.model_dump_json()
            if hit := pattern.search(text):
                found.append(
                    Found(
                        source="case",
                        where=case.id,
                        incident_id=case.incident_id,
                        time=(case.closed or case.opened).isoformat(),
                        text=_excerpt(text, hit),
                    )
                )

    for source, folder, glob in (
        ("report", data / "reports", "*.md"),
        ("snapshot", data / "watch" / "incidents", "*.json"),
    ):
        if not folder.is_dir():
            continue
        for file in sorted(folder.glob(glob)):
            lines = file.read_text("utf-8", errors="replace").splitlines()
            hits = [(n, line, m) for n, line in enumerate(lines, 1) if (m := pattern.search(line))]
            where = file.relative_to(data)
            for n, line, m in hits[:PER_FILE]:
                found.append(
                    Found(
                        source=source,
                        where=f"{where}:{n}",
                        incident_id=file.stem,
                        text=_excerpt(line, m),
                    )
                )
            if len(hits) > PER_FILE:
                more[str(where)] = len(hits) - PER_FILE

    db = data / "response.sqlite"
    if db.exists():
        raw = re.compile(pattern.pattern.encode(), re.IGNORECASE)
        with sqlite3.connect(db, timeout=30) as conn:
            tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master")}
            if "checkpoints" in tables:
                named = {
                    thread
                    for thread, blob in conn.execute(
                        "SELECT thread_id, checkpoint FROM checkpoints"
                    )
                    if isinstance(blob, bytes) and raw.search(blob)
                }
                found += [
                    Found(
                        source="session",
                        where=f"response.sqlite, thread {t}",
                        incident_id=t,
                        text="the response session's saved state names the subject",
                    )
                    for t in sorted(named)
                ]

    return Export(
        subject_sha256=hashlib.sha256(value.strip().lower().encode()).hexdigest(),
        generated=now.isoformat(timespec="seconds"),
        found=found,
        more=more,
    )


def markdown(export: Export, value: str) -> str:
    """The DPO's copy: what was found, where, and what lies outside socassist."""
    from soc_assistant.chat.cards import safe

    authored = sum(f.role == "author" for f in export.found)
    lines = [
        f"# Data subject export: {safe(value, [], 120)}",
        "",
        f"Generated {export.generated} from the socassist data directory. "
        f"{len(export.found)} mention(s) in {len(export.incidents)} incident(s); "
        f"{authored} audit entr{'y' if authored == 1 else 'ies'} written by this person.",
        "",
        "Outside socassist, look also in: the SIEM (Wazuh: the raw events), the war room "
        "(Mattermost: the incident threads), and the hosts' own logs.",
        "",
    ]
    for source, title in (
        ("audit", "Audit log"),
        ("case", "Cases"),
        ("report", "Post-incident reports"),
        ("snapshot", "Incident snapshots (log lines)"),
        ("session", "Response sessions"),
    ):
        rows = [f for f in export.found if f.source == source]
        if not rows:
            continue
        lines += [f"## {title} ({len(rows)})", "", "| Where | Incident | Time | Role | Content |"]
        lines.append("|---|---|---|---|---|")
        lines += [
            f"| {f.where} | {f.incident_id or ''} | {(f.time or '')[:19]} | {f.role} | "
            f"{safe(f.text, [], EXCERPT + 20)} |"
            for f in rows
        ]
        lines.append("")
    if export.more:
        lines += ["Not listed (more mentions in the same file):", ""]
        lines += [f"* {where}: {count} more" for where, count in export.more.items()]
        lines.append("")
    return "\n".join(lines)


def write(path: Path, text: str) -> None:
    """Readable by the service account only: the export is personal data."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    path.touch(mode=0o600, exist_ok=True)
    path.chmod(0o600)
    path.write_text(text, encoding="utf-8")


def audit_entry(export: Export, path: Path) -> dict[str, Any]:
    """What the audit log keeps: who asked is the entry's author, the subject only as a digest."""
    return {
        "subject_sha256": export.subject_sha256,
        "mentions": len(export.found),
        "incidents": len(export.incidents),
        "path": str(path),
    }
