"""Regulatory clocks: the deadlines, the reminders, and that only leads decide."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

from soc_assistant.config import Settings
from soc_assistant.response import AuditLog
from soc_assistant.response.compliance import (
    add_month,
    hints,
    obligations,
    reminders_due,
    stage,
)
from tests.test_triage import honeytoken_incident

AWARE = datetime(2026, 12, 17, 9, 0, tzinfo=UTC)
NIS2 = Settings(_env_file=None, nis2_entity=True)


def test_add_month_keeps_the_day_or_takes_the_last() -> None:
    assert add_month(datetime(2026, 12, 15, 9, 0)) == datetime(2027, 1, 15, 9, 0)
    assert add_month(datetime(2027, 1, 31, 9, 0)) == datetime(2027, 2, 28, 9, 0)


def test_hints_say_why_a_regulation_may_apply() -> None:
    incident = honeytoken_incident()
    found = hints(incident, NIS2)
    assert any("may be a significant incident" in h for h in found["nis2"])
    assert any("what it serves may be personal data" in h for h in found["gdpr"])
    assert any("tactics Credential Access" in h for h in found["gdpr"])
    assert hints(incident, Settings(_env_file=None))["nis2"] == []  # not a NIS2 entity


def test_the_deadlines(tmp_path: Path) -> None:
    audit = AuditLog(tmp_path / "a.jsonl")
    incident = honeytoken_incident()
    nis2, gdpr = obligations(incident, AWARE, audit.entries(), NIS2)
    due = {d.key: d.due for d in [*nis2.deadlines, *gdpr.deadlines]}
    assert due == {
        "nis2_early_warning": AWARE + timedelta(hours=24),
        "nis2_notification": AWARE + timedelta(hours=72),
        "nis2_final_report": datetime(2027, 1, 20, 9, 0, tzinfo=UTC),
        "gdpr_authority": AWARE + timedelta(hours=72),
        "gdpr_people": None,
    }
    assert [o.regulation for o in obligations(incident, AWARE, [], Settings(_env_file=None))] == [
        "gdpr"
    ]

    # The final report runs from the notification actually sent.
    audit.append("carol", "compliance", incident.id, {"regulation": "nis2", "decision": "applies"})
    audit.append(
        "carol",
        "compliance",
        incident.id,
        {"regulation": "nis2", "decision": "sent", "deadline": "nis2_notification"},
    )
    nis2, _ = obligations(incident, AWARE, audit.entries(), NIS2)
    sent_at = datetime.fromisoformat(nis2.sent["nis2_notification"][1])
    assert nis2.status == "applies"
    assert nis2.decided_by == "carol"
    assert nis2.deadlines[2].due == add_month(sent_at)
    assert [d.key for d in nis2.open] == ["nis2_early_warning", "nis2_final_report"]


def test_ruled_out_means_no_more_clocks(tmp_path: Path) -> None:
    audit = AuditLog(tmp_path / "a.jsonl")
    incident = honeytoken_incident()
    audit.append(
        "carol", "compliance", incident.id, {"regulation": "gdpr", "decision": "not_applicable"}
    )
    (gdpr,) = obligations(incident, AWARE, audit.entries(), Settings(_env_file=None))
    assert gdpr.open == []
    assert reminders_due([gdpr], audit.entries(), incident.id, AWARE + timedelta(days=9)) == []


def test_stages() -> None:
    (gdpr,) = obligations(honeytoken_incident(), AWARE, [], Settings(_env_file=None))
    authority = gdpr.deadlines[0]
    at = {h: stage(authority, AWARE + timedelta(hours=h)) for h in (10, 36, 54, 71.5, 73)}
    assert at == {10: None, 36: "half", 54: "three_quarters", 71.5: "one_hour", 73: "overdue"}
    assert stage(gdpr.deadlines[1], AWARE + timedelta(days=30)) is None  # no fixed clock


def test_each_stage_is_reminded_once_and_only_the_latest(tmp_path: Path) -> None:
    audit = AuditLog(tmp_path / "a.jsonl")
    incident = honeytoken_incident()
    settings = Settings(_env_file=None)

    def due(hours: float) -> list[tuple[str, str]]:
        found = obligations(incident, AWARE, audit.entries(), settings)
        return [
            (d.key, s)
            for d, s in reminders_due(
                found, audit.entries(), incident.id, AWARE + timedelta(hours=hours)
            )
        ]

    assert due(40) == [("gdpr_authority", "half")]
    audit.append(
        "assistant",
        "compliance.reminder",
        incident.id,
        {"deadline": "gdpr_authority", "stage": "half"},
    )
    assert due(41) == []
    assert due(80) == [("gdpr_authority", "overdue")]  # skipped stages are not posted late
    audit.append(
        "assistant",
        "compliance.reminder",
        incident.id,
        {"deadline": "gdpr_authority", "stage": "overdue"},
    )
    assert due(90) == []
