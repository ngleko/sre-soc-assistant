"""The post-incident report: facts from the audit log only, escaped, and honest about the log."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import respx
from httpx import Response
from typer.testing import CliRunner

from soc_assistant.cli import app
from soc_assistant.config import get_settings
from soc_assistant.report import build_report, digest
from soc_assistant.response import AuditLog, audit_log
from tests.test_chat_server import _clocks_room, _press
from tests.test_cli import _offline

runner = CliRunner()
API = "http://localhost:8065/api/v4"


def _war_room(tmp_path: Path):  # type: ignore[no-untyped-def]
    """A response decided in the war room, a hostile question, and the clocks decided."""
    room = _clocks_room(tmp_path)
    room.click("approve")
    room.click("approve")
    room.click("approve", user="u-carol")
    while room.pending() is not None:
        room.click("reject", user="u-bob")
    _press(room, "NIS2 applies", "u-carol")
    _press(room, "NIS2: early warning sent", "u-carol")
    room.audit.append(
        "bob",
        "chat.question",
        room.incident.id,
        {
            "question": "see ![x](https://evil.example/?q=1) @channel",
            "claims": [{"text": "a guess", "evidence": []}],
        },
    )
    return room


def test_the_report_tells_what_the_log_recorded(tmp_path: Path) -> None:
    room = _war_room(tmp_path)
    now = room.now + timedelta(hours=30)
    text = build_report(
        room.incident, room.audit.entries(), room.audit.verify(), room.settings, now
    )
    assert text.startswith(f"# Post-incident report · {room.incident.id}")
    assert "(chain intact," in text
    for section in (
        "## 1. Summary",
        "## 2. Timeline",
        "## 3. Response actions",
        "## 4. Measures",
        "## 5. Regulatory notifications",
        "## 6. Lessons learned",
    ):
        assert section in text
    assert "| isolate_host | host:srv-web-01 | executed | alice, carol |" in text
    assert "approval 1 given, another needed" in text
    assert "* Decisions:" in text
    assert "by 3 people" in text
    assert "Time to the first containment executed:" in text
    # The early warning was sent on time; the notification is still open (30 h of 72).
    assert "| NIS2 | applies (carol) | Early warning to the CSIRT or competent authority |" in text
    assert "| yes |" in text
    assert "| GDPR | not assessed |" in text
    assert "proposed step(s) rejected" in text
    assert "1 answer sentence(s) in the thread cited no log line" in text
    assert "Root cause: _to write_" in text
    # Attacker text cannot format, link or mention, even in a file.
    assert "![x](" not in text
    assert "https://" not in text
    assert "@channel" not in text

    late = build_report(
        room.incident,
        room.audit.entries(),
        room.audit.verify(),
        room.settings,
        room.now + timedelta(days=4),
    )
    assert "**overdue**" in late
    assert "Regulatory deadlines missed or open past due" in late
    assert digest(text) != digest(late)


def test_a_revised_ruling_shows_its_history(tmp_path: Path) -> None:
    room = _war_room(tmp_path)
    _press(room, "GDPR applies", "u-carol")
    _press(room, "GDPR no longer applies", "u-carol")
    text = build_report(
        room.incident, room.audit.entries(), room.audit.verify(), room.settings, room.now
    )
    assert "| GDPR | does not apply (carol), revised: applies (carol, " in text
    assert "→ does not apply (carol, " in text
    assert "| n/a |" in text


def test_the_team_conclusions_come_from_case_close(tmp_path: Path) -> None:
    room = _war_room(tmp_path)
    room.audit.append(
        "carol",
        "case.closed",
        room.incident.id,
        {
            "classification": "true_positive",
            "root_cause": "an exposed admin upload",
            "resolution": "patched",
            "lessons": "alert on uploads to /uploads",
        },
    )
    text = build_report(
        room.incident, room.audit.entries(), room.audit.verify(), room.settings, room.now
    )
    assert "* Root cause (carol): an exposed admin upload" in text
    assert "_to write_" not in text


def test_a_broken_chain_is_said_first(tmp_path: Path) -> None:
    room = _war_room(tmp_path)
    path = room.audit.path
    lines = path.read_text().splitlines()
    tampered = json.loads(lines[3])
    tampered["actor"] = "mallory"
    lines[3] = json.dumps(tampered)
    path.write_text("\n".join(lines) + "\n")
    log = AuditLog(path)
    text = build_report(room.incident, log.entries(), log.verify(), room.settings, room.now)
    assert "CHAIN BROKEN: content changed after it was written" in text.splitlines()[2]


def test_a_report_without_thread_or_decision(tmp_path: Path) -> None:
    room = _clocks_room(tmp_path)
    entries = [e for e in room.audit.entries() if e.event != "chat.thread"]
    text = build_report(
        room.incident, entries, room.audit.verify(), room.settings, datetime.now(UTC)
    )
    assert "No war-room thread: no regulatory clock was started." in text
    assert "* No human decision recorded." in text


@respx.mock
def test_the_report_command(monkeypatch, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    _offline(monkeypatch, tmp_path)
    monkeypatch.setenv("SOCA_CHAT_TOKEN", "tok")
    get_settings.cache_clear()
    listed = json.loads(
        runner.invoke(app, ["incidents", "-f", "tests/fixtures/wazuh", "--json"]).output
    )
    target = next(i["id"] for i in listed if len(i["hosts"]) == 2)
    base = ["report", "-i", target, "-f", "tests/fixtures/wazuh"]
    assert (
        runner.invoke(app, ["report", "-i", "INC-nope", "-f", "tests/fixtures/wazuh"]).exit_code
        == 1
    )
    made = runner.invoke(app, base)
    assert made.exit_code == 0, made.output
    written = tmp_path / "reports" / f"{target}.md"
    assert written.read_text().startswith(f"# Post-incident report · {target}")
    (entry,) = [e for e in audit_log(get_settings()).entries() if e.event == "report"]
    assert entry.data["sha256"] == digest(written.read_text())

    no_thread = runner.invoke(app, [*base, "--post"])
    assert no_thread.exit_code == 1
    assert "has no war-room thread" in no_thread.output

    (tmp_path / "chat-threads.json").write_text(json.dumps({target: "ROOT"}))
    respx.get(f"{API}/teams/name/soc/channels/name/soc-incidents").mock(
        Response(200, json={"id": "C"})
    )
    uploaded = respx.post(f"{API}/files").mock(Response(201, json={"file_infos": [{"id": "F1"}]}))
    posted = respx.post(f"{API}/posts").mock(Response(201, json={"id": "P"}))
    sent = runner.invoke(app, [*base, "--post", "-o", str(tmp_path / "r.md")])
    assert sent.exit_code == 0, sent.output
    assert (
        b'filename="' + f"{target}-report.md".encode() + b'"' in uploaded.calls[0].request.content
    )
    body = json.loads(posted.calls[0].request.content)
    assert body["file_ids"] == ["F1"]
    assert body["root_id"] == "ROOT"
