"""Regulatory clocks: what NIS2 and the GDPR may require after an incident, and by when.

The code does not decide whether a regulation applies: that is a legal judgement. It says why
one *may* apply (hints from the incident), starts the clocks, and a lead decides: applies, does
not apply, report sent. Until a lead decides, the clocks run, since the deadlines do not wait.

Deadlines (EU texts; national law may add to them, check it):

* NIS2, Directive (EU) 2022/2555, Art. 23(4), for a *significant* incident of an essential or
  important entity: early warning within 24 h of becoming aware, incident notification within
  72 h, final report within one month of the notification.
* GDPR, Regulation (EU) 2016/679: notify the supervisory authority within 72 h of becoming aware
  of a personal data breach, unless it is unlikely to result in a risk (Art. 33); tell the
  people concerned without undue delay when the risk is high (Art. 34); document every breach
  (Art. 33(5)), which the audit log and the post-incident report support.

The clocks start when the incident's thread opened: the moment the team was told. The legal start
is when the organisation became aware, which a lead may judge earlier.

The state lives in the audit log (``compliance`` entries), so it survives restarts and the
post-incident report can show who decided what, and when.
"""

from __future__ import annotations

import calendar
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Literal

from soc_assistant.config import Settings
from soc_assistant.correlation import Incident
from soc_assistant.response.audit import AuditEntry

Regulation = Literal["nis2", "gdpr"]
Decision = Literal["applies", "not_applicable", "sent"]
DECISIONS: tuple[Decision, ...] = ("applies", "not_applicable", "sent")
EVENT = "compliance"
REMINDER = "compliance.reminder"
STAGES = ("half", "three_quarters", "one_hour", "overdue")

TITLE = {"nis2": "NIS2", "gdpr": "GDPR"}
SOURCE = {
    "nis2": "Directive (EU) 2022/2555, Art. 23",
    "gdpr": "Regulation (EU) 2016/679, Art. 33-34",
}
_DATA_TACTICS = {"Credential Access", "Collection", "Exfiltration"}
_DATA_TECHNIQUES = {
    "T1190": "a public-facing application was exploited: what it serves may be personal data",
    "T1078": "a valid account was used: its owner's data is exposed",
}


@dataclass(frozen=True)
class Deadline:
    key: str
    regulation: Regulation
    title: str
    due: datetime | None  # None: "without undue delay", no fixed clock
    contents: str
    starts: datetime
    short: str = ""  # the button's label


@dataclass
class Obligation:
    regulation: Regulation
    hints: list[str]
    deadlines: list[Deadline]
    status: Literal["to_assess", "applies", "not_applicable"] = "to_assess"
    decided_by: str | None = None
    sent: dict[str, tuple[str, str]] = field(default_factory=dict)  # key -> (by, ISO time)
    # every applies / not_applicable ruling, oldest first: (decision, by, ISO time). A lead may
    # revise a ruling (facts change, legal advice arrives); the latest one holds, none is erased.
    rulings: list[tuple[str, str, str]] = field(default_factory=list)

    @property
    def revised(self) -> bool:
        return len(self.rulings) > 1

    @property
    def open(self) -> list[Deadline]:
        """Deadlines still to meet: none once a lead ruled the regulation out."""
        if self.status == "not_applicable":
            return []
        return [d for d in self.deadlines if d.key not in self.sent]


RULING = {"applies": "applies", "not_applicable": "does not apply"}


def rulings_text(obligation: Obligation, who: Callable[[str], str] = str) -> str:
    """The rulings of a regulation, oldest first: 'applies (carol, 12-18 10:02) → ...'.

    ``who`` renders a lead's name (a username comes from the chat: the caller escapes it).
    """
    return " → ".join(
        f"{RULING[d]} ({who(by)}, {at[5:16].replace('T', ' ')})" for d, by, at in obligation.rulings
    )


def add_month(moment: datetime) -> datetime:
    month = moment.month % 12 + 1
    year = moment.year + (moment.month == 12)
    day = min(moment.day, calendar.monthrange(year, month)[1])
    return moment.replace(year=year, month=month, day=day)


def hints(incident: Incident, settings: Settings) -> dict[Regulation, list[str]]:
    """Why each regulation may apply, from the incident alone (an empty list: no sign of it)."""
    nis2: list[str] = []
    if settings.nis2_entity:
        if incident.severity in ("high", "critical"):
            nis2.append(f"rated {incident.severity}: it may be a significant incident")
        if "Impact" in incident.tactics:
            nis2.append("the attack reached the Impact tactic: service disruption is possible")
    gdpr = [f"{t}: {why}" for t, why in _DATA_TECHNIQUES.items() if t in incident.techniques]
    if tactics := sorted(_DATA_TACTICS & set(incident.tactics)):
        gdpr.append(f"tactics {', '.join(tactics)}: data may have been read or taken")
    if users := sorted({e.value for e in incident.entities if str(e.kind) == "user"}):
        gdpr.append(f"accounts involved ({', '.join(users[:4])}): they belong to people")
    return {"nis2": nis2, "gdpr": gdpr}


def obligations(
    incident: Incident, aware: datetime, entries: Sequence[AuditEntry], settings: Settings
) -> list[Obligation]:
    """The incident's obligations, their deadlines, and what leads decided so far."""
    found = hints(incident, settings)
    mine = [e for e in entries if e.incident_id == incident.id and e.event == EVENT]
    result: list[Obligation] = []
    if settings.nis2_entity:
        result.append(Obligation("nis2", found["nis2"], []))
    result.append(Obligation("gdpr", found["gdpr"], []))
    for obligation in result:
        for entry in mine:
            if entry.data.get("regulation") != obligation.regulation:
                continue
            decision = entry.data.get("decision")
            if decision in ("applies", "not_applicable"):
                obligation.status = decision
                obligation.decided_by = entry.actor
                obligation.rulings.append((decision, entry.actor, entry.time))
            elif decision == "sent" and entry.data.get("deadline"):
                obligation.sent[str(entry.data["deadline"])] = (entry.actor, entry.time)
        obligation.deadlines = _deadlines(obligation, aware)
    return result


def _deadlines(obligation: Obligation, aware: datetime) -> list[Deadline]:
    if obligation.regulation == "gdpr":
        return [
            Deadline(
                "gdpr_authority",
                "gdpr",
                "Notify the supervisory authority (Art. 33)",
                aware + timedelta(hours=72),
                "nature of the breach, categories and approximate number of people and records,"
                " contact of the DPO, likely consequences, measures taken or proposed",
                aware,
                short="authority notified",
            ),
            Deadline(
                "gdpr_people",
                "gdpr",
                "Tell the people concerned, if the risk to them is high (Art. 34)",
                None,
                "in clear language: what happened, likely consequences, measures, a contact",
                aware,
                short="people told",
            ),
        ]
    notified = obligation.sent.get("nis2_notification")
    final_from = datetime.fromisoformat(notified[1]) if notified else aware + timedelta(hours=72)
    return [
        Deadline(
            "nis2_early_warning",
            "nis2",
            "Early warning to the CSIRT or competent authority",
            aware + timedelta(hours=24),
            "is the incident suspected of being unlawful or malicious, could it have a"
            " cross-border impact",
            aware,
            short="early warning sent",
        ),
        Deadline(
            "nis2_notification",
            "nis2",
            "Incident notification",
            aware + timedelta(hours=72),
            "update of the early warning, initial assessment (severity, impact), indicators of"
            " compromise",
            aware,
            short="notification sent",
        ),
        Deadline(
            "nis2_final_report",
            "nis2",
            "Final report",
            add_month(final_from),
            "detailed description, type of threat or root cause, mitigation applied and"
            " ongoing, cross-border impact",
            final_from,
            short="final report sent",
        ),
    ]


def stage(deadline: Deadline, now: datetime) -> str | None:
    """The latest reminder stage ``now`` has reached for an open deadline, or None."""
    if deadline.due is None:
        return None
    if now >= deadline.due:
        return "overdue"
    span = deadline.due - deadline.starts
    if deadline.due - now <= timedelta(hours=1):
        return "one_hour"
    if now - deadline.starts >= span * 3 / 4:
        return "three_quarters"
    if now - deadline.starts >= span / 2:
        return "half"
    return None


def reminders_due(
    obligations_: Sequence[Obligation],
    entries: Sequence[AuditEntry],
    incident_id: str,
    now: datetime,
) -> list[tuple[Deadline, str]]:
    """(deadline, stage) pairs not yet reminded: one post per stage reached, latest only."""
    done = {
        (e.data.get("deadline"), e.data.get("stage"))
        for e in entries
        if e.incident_id == incident_id and e.event == REMINDER
    }
    due: list[tuple[Deadline, str]] = []
    for obligation in obligations_:
        for deadline in obligation.open:
            reached = stage(deadline, now)
            if reached is None:
                continue
            later = STAGES[STAGES.index(reached) :]
            if not any((deadline.key, s) in done for s in later):
                due.append((deadline, reached))
    return due
