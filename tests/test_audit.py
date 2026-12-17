"""The audit log: every way of rewriting history after the fact must be caught."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from soc_assistant.cli import app
from soc_assistant.config import get_settings
from soc_assistant.response import AuditLog
from soc_assistant.response.audit import GENESIS

runner = CliRunner()


def filled(path: Path, key: bytes | None = None) -> AuditLog:
    log = AuditLog(path, key)
    log.append("assistant", "triage", "INC-1", {"classification": "true_positive"})
    log.append("alice", "decision", "INC-1", {"action": "block_ip", "decision": "approve"})
    log.append("bob", "decision", "INC-1", {"action": "isolate_host", "decision": "reject"})
    return log


def lines(path: Path) -> list[dict]:  # type: ignore[type-arg]
    return [json.loads(line) for line in path.read_text().splitlines()]


def write(path: Path, entries: list[dict]) -> None:  # type: ignore[type-arg]
    path.write_text("".join(json.dumps(e) + "\n" for e in entries))


def test_entries_chain_and_verify(tmp_path: Path) -> None:
    log = filled(tmp_path / "audit.jsonl")
    entries = log.entries()
    assert [e.seq for e in entries] == [1, 2, 3]
    assert entries[0].prev == GENESIS
    assert entries[1].prev == entries[0].hash
    check = log.verify()
    assert check.ok
    assert (check.entries, check.head) == (3, entries[-1].hash)
    assert AuditLog(tmp_path / "none.jsonl").verify().ok  # an empty log is a valid one


@pytest.mark.parametrize(
    ("tamper", "line", "problem"),
    [
        (  # the rejection becomes an approval
            lambda e: [e[0], e[1], {**e[2], "data": {**e[2]["data"], "decision": "approve"}}],
            3,
            "content changed",
        ),
        (lambda e: [e[0], e[2]], 2, "does not follow"),  # an entry removed
        (lambda e: [e[1], e[0], e[2]], 1, "does not follow"),  # reordered
        (lambda e: [e[0], e[1], e[2], e[2]], 4, "does not follow"),  # replayed
        (lambda e: [e[0], {**e[1], "actor": "carol"}, e[2]], 2, "content changed"),
    ],
)
def test_rewriting_history_is_caught(tamper, line: int, problem: str, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    path = tmp_path / "audit.jsonl"
    log = filled(path)
    write(path, tamper(lines(path)))
    check = log.verify()
    assert not check.ok
    assert check.line == line
    assert problem in (check.problem or "")


def test_a_rebuilt_chain_needs_the_key(tmp_path: Path) -> None:
    """Without a key, someone who rewrites the whole file can rebuild every hash."""
    path = tmp_path / "audit.jsonl"
    filled(path, key=b"kept-outside-the-repo")
    forged = tmp_path / "forged.jsonl"
    attacker = AuditLog(forged)  # rebuilds the log, but does not have the key
    for e in lines(path):
        data = {**e["data"], "decision": "approve"} if e["event"] == "decision" else e["data"]
        attacker.append(e["actor"], e["event"], e["incident_id"], data)
    assert attacker.verify().ok  # the unkeyed chain is consistent...
    check = AuditLog(forged, key=b"kept-outside-the-repo").verify()
    assert not check.ok  # ...but it does not verify with the key
    assert check.line == 1


def test_secrets_never_reach_the_log(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "audit.jsonl", secrets=["Zq9-deployment-secret"])
    log.append(
        "assistant",
        "triage",
        "INC-1",
        {"plan": [{"action": "Rotate AKIAIOSFODNN7EXAMPLE"}], "note": "key Zq9-deployment-secret"},
    )
    text = (tmp_path / "audit.jsonl").read_text()
    assert "AKIA" not in text
    assert "Zq9-deployment-secret" not in text
    assert log.verify().ok


def test_a_garbled_line_is_reported(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    log = filled(path)
    path.write_text(path.read_text() + "{not json\n")
    check = log.verify()
    assert (check.ok, check.line, check.problem) == (False, 4, "not a valid entry")


def test_cli_verify_head_and_show(tmp_path: Path) -> None:
    get_settings.cache_clear()
    path = get_settings().audit_path
    log = filled(path)
    verified = runner.invoke(app, ["audit", "verify"])
    assert verified.exit_code == 0
    assert "3 entries, chain intact" in verified.output
    assert log.entries()[-1].hash in runner.invoke(app, ["audit", "head"]).output
    shown = runner.invoke(app, ["audit", "show", "-i", "INC-1"], env={"COLUMNS": "200"})
    assert "alice" in shown.output
    assert "bob" in shown.output
    write(path, lines(path)[:1] + lines(path)[2:])
    broken = runner.invoke(app, ["audit", "verify"])
    assert broken.exit_code == 1
    assert "broken at line 2" in broken.output
