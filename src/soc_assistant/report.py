"""The post-incident report, built from the audit log alone: no model writes it.

Everything in it is a fact the log recorded (who decided what and when, what ran, what was asked,
which regulatory reports were sent), so the report is as trustworthy as the log, and the log is
checked first (hash chain). Text written by the model or by the attacker (the triage summary,
the plan's actions, questions and answers) still goes through ``safe()``: a report is opened in
viewers that render Markdown, where an attacker's image link would load.

The "lessons learned" section lists what the log shows went wrong or needed a person (steps
rejected or modified, injected data, uncited answers, late reports) and leaves the team's own
conclusions to write; a ``case close`` entry fills them in when it exists.
"""

from __future__ import annotations

import hashlib
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from soc_assistant.chat.cards import indicators, safe
from soc_assistant.config import Settings
from soc_assistant.correlation import Incident
from soc_assistant.response.audit import AuditCheck, AuditEntry, AuditLog
from soc_assistant.response.compliance import TITLE, obligations, rulings_text

CONTAINMENT = {"isolate_host", "block_ip", "block_domain", "disable_account"}
REPORT_EVENT = "report"


def _t(iso: str) -> datetime:
    return datetime.fromisoformat(iso)


def _span(start: str, end: str) -> str:
    seconds = int((_t(end) - _t(start)).total_seconds())
    if seconds < 120:
        return f"{seconds} s"
    if seconds < 7200:
        return f"{seconds // 60} min"
    return f"{seconds // 3600} h {seconds % 3600 // 60:02d}"


def _row(*cells: object) -> str:
    return "| " + " | ".join(str(c) for c in cells) + " |"


def build_report(
    incident: Incident,
    entries: Sequence[AuditEntry],
    check: AuditCheck,
    settings: Settings,
    now: datetime,
) -> str:
    iocs = indicators(incident)
    mine = [e for e in entries if e.incident_id == incident.id]

    def s(text: Any, limit: int = 300) -> str:
        return safe(str(text), iocs, limit)

    triage = next((e for e in mine if e.event == "triage"), None)
    thread = next((e for e in mine if e.event == "chat.thread"), None)
    decisions = [e for e in mine if e.event == "decision"]
    executions = [e for e in mine if e.event in ("execution", "rollback")]
    questions = [e for e in mine if e.event == "chat.question"]
    closed = next((e for e in reversed(mine) if e.event == "case.closed"), None)

    lines = [
        f"# Post-incident report · {incident.id}",
        "",
        f"Generated {now:%Y-%m-%d %H:%M} UTC from the audit log "
        f"({'chain intact' if check.ok else 'CHAIN BROKEN: ' + str(check.problem)}, "
        f"{check.entries} entries, head `{check.head[:16]}`). Every fact below is a log entry; "
        "the team writes the conclusions.",
        "",
        "## 1. Summary",
        "",
        _row("Severity", "Classification", "Detected activity (UTC)", "Hosts"),
        _row("---", "---", "---", "---"),
        _row(
            incident.severity,
            triage.data.get("classification", "?") if triage else "not triaged",
            f"{incident.start:%Y-%m-%d %H:%M} to {incident.end:%H:%M}",
            ", ".join(incident.hosts),
        ),
        "",
        f"**ATT&CK**: {', '.join(incident.techniques)}",
    ]
    if triage:
        lines += [
            "",
            f"**Triage** ({s(triage.data.get('model', '?'), 80)}, grounding "
            f"{triage.data.get('grounding', '?')}):",
        ]
        lines.append(f"> {s(triage.data.get('summary') or 'summary not recorded', 1500)}")
        if warning := triage.data.get("injection_warning"):
            lines.append(f"> ⚠️ {s(warning)}")

    # ---------------------------------------------------------------- timeline
    lines += [
        "",
        "## 2. Timeline (UTC)",
        "",
        _row("Time", "Who", "What"),
        _row("---", "---", "---"),
    ]
    lines.append(
        _row(f"{incident.start:%m-%d %H:%M:%S}", "detection", "first event of the incident")
    )
    lines.append(_row(f"{incident.end:%m-%d %H:%M:%S}", "detection", "last event of the incident"))
    for e in mine:
        what = _describe(e, s)
        if what:
            lines.append(_row(e.time[5:19].replace("T", " "), s(e.actor, 60), what))

    # ---------------------------------------------------------------- actions
    final: dict[int, dict[str, Any]] = {}
    plan = (triage.data.get("plan") if triage else None) or []
    for step in plan:
        final[int(step["step"])] = {
            "kind": step["kind"],
            "target": step["target"],
            "status": "proposed",
            "by": [],
            "detail": "",
        }
    for e in decisions:
        step = final.setdefault(
            int(e.data["step"]),
            {
                "kind": e.data["kind"],
                "target": e.data["target"],
                "status": "",
                "by": [],
                "detail": "",
            },
        )
        step["status"] = e.data["status"]
        step["target"] = e.data["target"]
        if e.actor not in step["by"] and e.data.get("decision") != "investigate":
            step["by"].append(e.actor)
    for e in executions:
        step = final.setdefault(
            int(e.data["step"]),
            {
                "kind": e.data["kind"],
                "target": e.data["target"],
                "status": "",
                "by": [],
                "detail": "",
            },
        )
        step["status"] = e.data.get("status", "rolled_back" if e.event == "rollback" else "")
        result = e.data.get("result") or {}
        step["detail"] = result.get("detail", "") if isinstance(result, dict) else str(result)
    lines += [
        "",
        "## 3. Response actions",
        "",
        _row("#", "Action", "Target", "Outcome", "Decided by", "Detail"),
        _row("---", "---", "---", "---", "---", "---"),
    ]
    for n in sorted(final):
        a = final[n]
        lines.append(
            _row(
                n,
                a["kind"],
                s(a["target"], 100),
                a["status"],
                ", ".join(s(b, 40) for b in a["by"]) or "policy",
                s(a["detail"], 160),
            )
        )

    # ---------------------------------------------------------------- measures
    first, last = (decisions[0], decisions[-1]) if decisions else (None, None)
    contained = next(
        (
            e
            for e in executions
            if e.data.get("kind") in CONTAINMENT and e.data.get("status") == "executed"
        ),
        None,
    )
    start = thread or triage
    people = Counter(e.actor for e in decisions)
    lines += ["", "## 4. Measures", ""]
    if start and first and last:
        lines.append(
            f"* Time to the first human decision: {_span(start.time, first.time)}; "
            f"to the last: {_span(start.time, last.time)}."
        )
    if start and contained:
        lines.append(
            f"* Time to the first containment executed: "
            f"{_span(start.time, contained.time)} ({contained.data['kind']})."
        )
    lines.append(
        f"* Decisions: {len(decisions)} by {len(people)} people ("
        + ", ".join(f"{s(p, 40)} {c}" for p, c in people.most_common())
        + ")."
        if decisions
        else "* No human decision recorded."
    )
    lines.append(f"* Questions asked in the thread: {len(questions)}.")

    # ---------------------------------------------------------------- regulatory
    lines += ["", "## 5. Regulatory notifications", ""]
    late: list[str] = []
    if thread:
        aware = _t(thread.time)
        lines += [
            f"Clocks started {aware:%Y-%m-%d %H:%M} UTC (thread opened).",
            "",
            _row("Regulation", "Decision", "Report", "Due (UTC)", "Sent (UTC)", "On time"),
            _row("---", "---", "---", "---", "---", "---"),
        ]
        for o in obligations(incident, aware, entries, settings):
            decided = {
                "to_assess": "not assessed",
                "applies": "applies",
                "not_applicable": "does not apply",
            }[o.status]
            decided += f" ({s(o.decided_by, 40)})" if o.decided_by else ""
            if o.revised:
                decided += ", revised: " + rulings_text(o, lambda name: s(name, 40))
            for d in o.deadlines:
                sent = o.sent.get(d.key)
                if o.status == "not_applicable":
                    verdict = "n/a"
                elif sent:
                    verdict = "yes" if d.due is None or _t(sent[1]) <= d.due else "**late**"
                else:
                    verdict = "**overdue**" if d.due and now > d.due else "open"
                if verdict in ("**late**", "**overdue**"):
                    late.append(f"{TITLE[o.regulation]} {d.title}")
                lines.append(
                    _row(
                        TITLE[o.regulation],
                        decided,
                        d.title,
                        f"{d.due:%m-%d %H:%M}" if d.due else "without undue delay",
                        f"{sent[1][5:16].replace('T', ' ')} ({s(sent[0], 40)})" if sent else "",
                        verdict,
                    )
                )
    else:
        lines.append("No war-room thread: no regulatory clock was started.")

    # ---------------------------------------------------------------- lessons
    lines += ["", "## 6. Lessons learned", "", "**What the log shows**", ""]
    shown = _observations(final, triage, questions, late, s)
    lines += shown or ["* Nothing the log flags."]
    lines += ["", "**The team's conclusions**", ""]
    if closed:
        for key, title in (
            ("root_cause", "Root cause"),
            ("resolution", "Resolution"),
            ("lessons", "Lessons"),
        ):
            lines.append(
                f"* {title} ({s(closed.actor, 40)}): {s(closed.data.get(key) or '-', 600)}"
            )
    else:
        lines += [
            "* Root cause: _to write_",
            "* What worked: _to write_",
            "* What did not: _to write_",
            "* Follow-up actions (owner, date): _to write_",
            "",
            "`socassist case close` records them in the log and the next report.",
        ]
    return "\n".join(lines) + "\n"


def _describe(e: AuditEntry, s: Any) -> str:
    d = e.data
    match e.event:
        case "triage":
            return f"triage: {d.get('classification')}, {len(d.get('plan') or [])} steps proposed"
        case "policy":
            return "policy decided who approves each step"
        case "chat.thread":
            return "war-room thread opened (regulatory clocks start)"
        case "decision":
            return f"step {d.get('step')} {d.get('kind')} {s(d.get('target'), 80)}: {_verb(d)}"
        case "execution":
            return f"step {d.get('step')} {d.get('kind')}: {d.get('status')}"
        case "rollback":
            return f"step {d.get('step')} {d.get('kind')}: rolled back"
        case "chat.question":
            return f"question: {s(d.get('question'), 160)}"
        case "compliance":
            what = d.get("deadline") or d.get("regulation")
            return f"{TITLE.get(str(d.get('regulation')), '?')}: {d.get('decision')} ({what})"
        case "compliance.reminder":
            return f"reminder: {d.get('deadline')} {d.get('stage')}"
        case "case.closed":
            return f"case closed: {d.get('classification')}"
        case "report":
            return "a report was generated"
    return ""


def _verb(d: dict[str, Any]) -> str:
    """What a decision entry did, in words (``pending`` alone says little)."""
    note = str(d.get("note") or "")
    if d.get("decision") == "investigate":
        return "asked about"
    if d.get("decision") == "approve":
        return "same person approved again (ignored)"
    if note.startswith("modified"):
        return f"modified, now {d.get('status')}"
    if d.get("status") == "pending":
        return f"approval {len(d.get('approvals') or [])} given, another needed"
    return str(d.get("status"))


def _observations(
    final: dict[int, dict[str, Any]],
    triage: AuditEntry | None,
    questions: Sequence[AuditEntry],
    late: Sequence[str],
    s: Any,
) -> list[str]:
    out: list[str] = []
    rejected = [
        f"{a['kind']} {s(a['target'], 80)}" for a in final.values() if a["status"] == "rejected"
    ]
    if rejected:
        out.append(
            f"* {len(rejected)} proposed step(s) rejected: {'; '.join(rejected)}. "
            "Was the plan wrong, or the runbook?"
        )
    if failed := [
        f"{a['kind']} ({a['status']})"
        for a in final.values()
        if a["status"] in ("failed", "manual", "skipped")
    ]:
        out.append(f"* Not executed as planned: {', '.join(failed)}.")
    if triage and triage.data.get("injection_warning"):
        out.append(
            "* The incident's data addressed an AI: check that no decision followed "
            "the attacker's text."
        )
    for note in (triage.data.get("guardrail_notes") or []) if triage else []:
        if "added back by code" in note:
            out.append(f"* {s(note)}.")
    uncited = sum(1 for q in questions for c in q.data.get("claims") or [] if not c.get("evidence"))
    if uncited:
        out.append(f"* {uncited} answer sentence(s) in the thread cited no log line.")
    if late:
        out.append(f"* Regulatory deadlines missed or open past due: {', '.join(late)}.")
    return out


def digest(report: str) -> str:
    return hashlib.sha256(report.encode()).hexdigest()


@dataclass(frozen=True)
class Written:
    text: str
    path: Path
    sha256: str
    check: AuditCheck


def write_report(
    incident: Incident, log: AuditLog, settings: Settings, now: datetime, out: Path | None = None
) -> Written:
    """The report, written to ``out`` (default ``.data/reports/<id>.md``), the log checked first.

    The command line and the war room's button both write it this way."""
    check = log.verify()
    text = build_report(incident, log.entries(), check, settings, now)
    path = out or settings.data_dir / "reports" / f"{incident.id}.md"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return Written(text, path, digest(text), check)


def report_post(incident_id: str, sha256: str, by: str | None = None) -> str:
    """The war-room message the report is attached to."""
    who = f", asked by {by}" if by else ""
    return (
        f"📄 Post-incident report for {incident_id}, built from the audit log{who} "
        f"(sha256 `{sha256[:16]}`). The team's conclusions are to write: "
        "`socassist case close` records them."
    )
