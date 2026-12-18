"""Organisation context (ADR 0013): routine work leaves the war room, an attacker does not."""

from __future__ import annotations

import shutil
from datetime import UTC, date, datetime
from pathlib import Path

import pytest
from pydantic import ValidationError
from typer.testing import CliRunner

from soc_assistant import context
from soc_assistant.config import Settings
from soc_assistant.context import Expected, OrgContext, parse
from soc_assistant.ingest import Entity, EntityKind, Event
from soc_assistant.ingest.wazuh import load_fixtures
from soc_assistant.pipeline import Detection, detect
from soc_assistant.triage.brief import UNTRUSTED_OPEN, build_brief

ROOT = Path(__file__).resolve().parent.parent
LAB = ROOT / "lab" / "context" / "organisation.yaml"
BENIGN = ROOT / "tests" / "fixtures" / "wazuh-benign"
ATTACKS = ROOT / "tests" / "fixtures" / "wazuh"
DAY = date(2026, 12, 18)  # the day the benign scenarios were recorded
SETTINGS = Settings(_env_file=None, trusted_sources=["198.51.100.7/32"], context_file=LAB)
BARE = Settings(_env_file=None, trusted_sources=["198.51.100.7/32"])


def _run(events: list[Event], settings: Settings = SETTINGS, today: date = DAY) -> Detection:
    return detect(events, settings, intel=False, today=today)


def _benign() -> list[Event]:
    return load_fixtures(BENIGN, SETTINGS)


def _severity_of(result: Detection, user: str) -> str:
    return next(i.severity for i in result.incidents if user in i.entities_of(EntityKind.USER))


def _entry(**changes: object) -> dict[str, object]:
    base: dict[str, object] = {
        "id": "job",
        "reason": "a routine job of the team",
        "owner": "platform team",
        "review_by": "2027-06-30",
        "signals": ["wazuh:5403"],
        "users": ["backup"],
    }
    return base | changes


# --- what it does --------------------------------------------------------------------------


def test_declared_routine_leaves_the_war_room_and_keeps_its_evidence() -> None:
    before, after = _run(_benign(), BARE), _run(_benign())
    assert _severity_of(before, "backup") == "critical"
    assert _severity_of(after, "backup") == "low"
    assert _severity_of(after, "release") == "low"
    assert _severity_of(after, "ops") == "low"
    # not declared: alice's typos stay for the model and the analyst
    assert _severity_of(after, "alice") == _severity_of(before, "alice") == "medium"

    backup = next(i for i in after.incidents if "backup" in i.entities_of(EntityKind.USER))
    # same incident, same evidence: nothing deleted, only capped and marked
    assert backup.id in {i.id for i in before.incidents}
    assert len(backup.signals) == 4
    transfer = next(s for s in backup.signals if s.name == "rules:large-transfer")
    assert (transfer.routine, transfer.level, transfer.level_detected) == ("nightly-backup", 3, 12)
    assert any(n.startswith("Routine 'nightly-backup' covers") for n in backup.context)


def test_the_attacks_are_untouched() -> None:
    attacks = load_fixtures(ATTACKS, SETTINGS)
    before, after = _run(attacks, BARE), _run(attacks)
    assert [(i.id, i.severity, i.score) for i in after.incidents] == [
        (i.id, i.severity, i.score) for i in before.incidents
    ]
    assert not any(s.routine for i in after.incidents for s in i.signals)


# --- an attacker behind a declared routine -------------------------------------------------


def _moved(events: list[Event], match: str, **update: object) -> list[Event]:
    return [e.model_copy(update=update) if match in e.message else e for e in events]


def test_the_admin_account_used_from_elsewhere_is_raised_whole() -> None:
    """sudo lines carry no address: the incident's actors decide for the whole session."""
    attacker = "203.0.113.66"
    events = [
        e.model_copy(
            update={
                "src_ip": attacker,
                "trusted_src": False,
                "entities": frozenset(
                    {x for x in e.entities if x.kind is not EntityKind.IP}
                    | {Entity(kind=EntityKind.IP, value=attacker)}
                ),
            }
        )
        if e.src_ip == "198.51.100.7"
        else e
        for e in _benign()
    ]
    result = _run(events)
    ops = next(i for i in result.incidents if "ops" in i.entities_of(EntityKind.USER))
    assert not ops.routine_signals
    assert ops.severity == "medium"


def test_the_release_account_used_from_another_internal_host_is_raised() -> None:
    """Internal addresses are not actors for correlation, yet they must match `sources`: file
    events carry no address, so the login decides for the files dropped in the session."""
    events = [
        e.model_copy(update={"src_ip": "172.30.0.99"}) if e.src_ip == "172.30.0.50" else e
        for e in _benign()
    ]
    release = next(i for i in _run(events).incidents if "release" in i.entities_of(EntityKind.USER))
    assert not release.routine_signals
    assert release.severity == "critical"


def test_the_backup_sent_elsewhere_stays_critical() -> None:
    events = _moved(_benign(), "backup.corp.example", domain="files.example.net")
    assert _severity_of(_run(events), "backup") == "critical"


def test_a_script_outside_the_release_folder_stays_critical() -> None:
    events = [
        e.model_copy(update={"path": "/srv/app/public/shell.php"})
        if (e.path or "").endswith("api/orders.php")
        else e
        for e in _benign()
    ]
    assert _severity_of(_run(events), "release") == "critical"


def test_an_expired_entry_covers_nothing() -> None:
    assert _severity_of(_run(_benign(), today=date(2027, 7, 1)), "backup") == "critical"


def test_a_signal_whose_evidence_is_missing_is_never_routine() -> None:
    result = _run(_benign(), BARE)
    lab = context.parse(LAB.read_text())
    assert any(
        s.routine
        for i in context.apply(result.incidents, result.events, lab, DAY)
        for s in i.signals
    )
    incidents = context.apply(result.incidents, [], lab, DAY)
    assert not any(s.routine for i in incidents for s in i.signals)


def test_hours_windows_including_across_midnight() -> None:
    at = datetime(2026, 12, 18, 9, 9, tzinfo=UTC)
    assert context._in_hours("09:00-10:00", at)
    assert not context._in_hours("01:00-03:00", at)
    assert context._in_hours("22:00-10:00", at)
    assert not context._in_hours("22:00-02:00", at)
    lab = context.parse(LAB.read_text())
    night = lab.model_copy(
        update={
            "expected": tuple(
                e.model_copy(update={"hours_utc": "01:00-03:00"}) for e in lab.expected
            )
        }
    )
    result = _run(_benign(), BARE)
    applied = context.apply(result.incidents, result.events, night, DAY)
    backup = next(i for i in applied if "backup" in i.entities_of(EntityKind.USER))
    assert backup.severity == "critical"  # the "nightly" job ran at 09:09


# --- what the file may say -----------------------------------------------------------------


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"signals": ["rules:honeytoken"]}, "can never be declared routine"),
        ({"signals": ["rules:prompt-injection"]}, "can never be declared routine"),
        ({"users": [], "hosts": ["srv-ssh-01"]}, "needs a condition besides hosts"),
        ({"sources": ["0.0.0.0/0"]}, "matches every address"),
        ({"sources": ["::/0"]}, "matches every address"),
        ({"commands": ["(unclosed"]}, "missing \\)"),
        ({"hours_utc": "25:00-26:00"}, "hour must be in"),
        ({"signals": []}, "at least 1 item"),
        ({"review_by": None}, "review_by"),
        ({"surprise": 1}, "Extra inputs are not permitted"),
    ],
)
def test_an_entry_too_broad_or_malformed_is_refused(
    changes: dict[str, object], message: str
) -> None:
    with pytest.raises(ValidationError, match=message):
        Expected.model_validate(_entry(**changes))


def test_duplicate_entry_ids_are_refused() -> None:
    with pytest.raises(ValidationError, match="duplicate expected id"):
        OrgContext.model_validate({"expected": [_entry(), _entry()]})
    with pytest.raises(ValueError, match="must be a mapping"):
        parse("- a list")


# --- sealing: fail-safe, never fail-open ---------------------------------------------------


def test_only_a_sealed_unchanged_file_is_used(tmp_path: Path) -> None:
    path = tmp_path / "org.yaml"
    shutil.copy(LAB, path)
    assert context.load(None).status == "none"
    assert context.load(tmp_path / "nope.yaml").context is None
    unsealed = context.load(path)
    assert (unsealed.status, unsealed.context) == ("unsealed", None)
    assert context.load(path, "warn").context is not None  # used, with a warning

    context.seal(path)
    assert context.load(path).status == "sealed"
    path.write_text(path.read_text().replace("2027-06-30", "2099-12-31", 1))
    changed = context.load(path)
    assert (changed.status, changed.context) == ("changed", None)

    pinned = context.digest(path)
    assert context.load(path, pinned=pinned).status == "sealed"  # the pin replaces the seal
    assert context.load(path, pinned="0" * 64).context is None

    path.write_text("expected: [{id: x}]")
    with pytest.raises(ValidationError):
        context.seal(path)  # an invalid file is never sealed
    assert context.load(path, "warn").status == "invalid"


def test_an_unsealed_file_changes_nothing(tmp_path: Path) -> None:
    path = tmp_path / "org.yaml"
    shutil.copy(LAB, path)
    settings = SETTINGS.model_copy(update={"context_file": path})
    assert _severity_of(_run(_benign(), settings), "backup") == "critical"


# --- what the model and the analyst see ----------------------------------------------------


def test_the_brief_states_the_context_above_the_fence_without_owners() -> None:
    result = _run(_benign())
    alice = next(i for i in result.incidents if "alice" in i.entities_of(EntityKind.USER))
    text = build_brief(alice, result.events_by_id).text
    head = text.split(UNTRUSTED_OPEN)[0]
    assert "ORGANISATION CONTEXT" in head
    assert "Account alice: person, usually connects from 192.0.2.80/32" in head
    assert "Alice (developer)" not in text  # an owner may name a person: never sent
    backup = next(i for i in result.incidents if "backup" in i.entities_of(EntityKind.USER))
    assert "routine 'nightly-backup'" in build_brief(backup, result.events_by_id).text


def test_usage_counts_what_each_entry_covered() -> None:
    result = _run(_benign())
    rows = {r.id: r for r in context.usage(result.incidents, context.parse(LAB.read_text()), DAY)}
    assert (rows["web-release"].signals, rows["web-release"].incidents) == (7, 1)
    assert rows["nightly-backup"].events == 3
    late = context.usage(result.incidents, context.parse(LAB.read_text()), date(2028, 1, 1))
    assert all(r.expired for r in late)


def test_the_context_commands(tmp_path: Path) -> None:
    from soc_assistant.cli import app

    runner = CliRunner()
    path = tmp_path / "org.yaml"
    shutil.copy(LAB, path)
    checked = runner.invoke(app, ["context", "check", str(path), "-f", str(BENIGN)])
    assert checked.exit_code == 1
    assert "unsealed" in checked.output
    sealed = runner.invoke(app, ["context", "seal", str(path)])
    assert sealed.exit_code == 0
    assert "SOCA_CONTEXT_SHA256=" in sealed.output
    checked = runner.invoke(app, ["context", "check", str(path), "-f", str(BENIGN)])
    assert checked.exit_code == 0, checked.output
    assert "nightly-backup" in checked.output
    assert "4 account(s)" in checked.output
    (tmp_path / "bad.yaml").write_text("expected: [{id: x}]")
    refused = runner.invoke(app, ["context", "seal", str(tmp_path / "bad.yaml")])
    assert refused.exit_code == 1
    assert "Not sealed" in refused.output
