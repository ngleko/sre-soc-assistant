"""A data subject's request: every store searched, whole words only, the export kept private."""

from __future__ import annotations

import json
import sqlite3
import stat
from datetime import UTC, datetime
from pathlib import Path

import pytest
from typer.testing import CliRunner

from soc_assistant import subject
from soc_assistant.cases import Case, CaseStore
from soc_assistant.cli import app
from soc_assistant.config import Settings, get_settings
from soc_assistant.response.audit import AuditLog

NOW = datetime(2026, 12, 19, tzinfo=UTC)


def _seed(data: Path) -> AuditLog:
    log = AuditLog(data / "audit.jsonl")
    log.append("alice", "decision", "INC-1", {"action": "disable deploy on srv-ssh-01"})
    log.append("assistant", "triage", "INC-2", {"summary": "10.0.0.12 scanned the web server"})
    CaseStore(None, data / "cases.jsonl").save(
        Case(id="CASE-1", title="t", incident_id="INC-1", opened=NOW, entities=["user:deploy"])
    )
    (data / "reports").mkdir()
    (data / "reports" / "INC-1.md").write_text("# Report\n\n* deploy logged in from 10.0.0.1\n")
    snapshots = data / "watch" / "incidents"
    snapshots.mkdir(parents=True)
    (snapshots / "INC-1.json").write_text('{"message": "Accepted password for deploy"}\n')
    with sqlite3.connect(data / "response.sqlite") as db:
        db.execute("CREATE TABLE checkpoints (thread_id TEXT, checkpoint BLOB)")
        db.execute("INSERT INTO checkpoints VALUES ('INC-1', ?)", (b"\x87\xa4user\xa6deploy",))
        db.execute("INSERT INTO checkpoints VALUES ('INC-2', ?)", (b"\x87\xa4user\xa8deployer",))
    return log


def test_every_store_is_searched(tmp_path: Path) -> None:
    log = _seed(tmp_path)
    found = subject.gather(Settings(_env_file=None, data_dir=tmp_path), log, "DEPLOY", NOW)
    assert {f.source for f in found.found} == {"audit", "case", "report", "snapshot", "session"}
    assert found.incidents == ["INC-1"]  # "deployer" is someone else
    assert [f.where for f in found.found if f.source == "report"] == ["reports/INC-1.md:3"]
    assert (
        found.subject_sha256
        == subject.gather(
            Settings(_env_file=None, data_dir=tmp_path), log, " deploy ", NOW
        ).subject_sha256
    )


def test_whole_words_only_and_the_analyst_as_author(tmp_path: Path) -> None:
    log = _seed(tmp_path)
    settings = Settings(_env_file=None, data_dir=tmp_path)
    address = subject.gather(settings, log, "10.0.0.1", NOW)
    assert [f.source for f in address.found] == ["report"]  # not 10.0.0.12
    analyst = subject.gather(settings, log, "alice", NOW)
    assert [(f.source, f.role) for f in analyst.found] == [("audit", "author")]
    with pytest.raises(ValueError, match="at least 3 characters"):
        subject.gather(settings, log, "al", NOW)


def test_the_export_is_private_and_the_log_keeps_only_a_digest(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _seed(tmp_path)
    monkeypatch.setenv("SOCA_DATA_DIR", str(tmp_path))
    get_settings.cache_clear()
    result = CliRunner().invoke(app, ["subject", "export", "deploy"])
    get_settings.cache_clear()
    assert result.exit_code == 0, result.output
    [path] = (tmp_path / "exports").glob("subject-*.md")
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    text = path.read_text()
    assert text.startswith("# Data subject export: deploy")
    assert "## Response sessions (1)" in text
    assert "Mattermost" in text  # what lies outside socassist is said
    entry = AuditLog(tmp_path / "audit.jsonl").entries()[-1]
    assert entry.event == subject.EVENT
    assert "deploy" not in json.dumps(entry.data)
    assert entry.data["mentions"] == 5
