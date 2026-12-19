"""Heartbeats and their verdicts: what the company's monitoring sees."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from starlette.testclient import TestClient
from typer.testing import CliRunner

from soc_assistant import health
from soc_assistant.cli import app
from soc_assistant.config import get_settings

T0 = datetime(2026, 12, 19, 8, tzinfo=UTC)


def _heart(tmp_path: Path, service: str = "watch") -> tuple[health.Heart, list[datetime]]:
    clock = [T0]
    return health.Heart(tmp_path, service, clock=lambda: clock[0]), clock


def test_each_state_is_told_apart(tmp_path: Path) -> None:
    heart, clock = _heart(tmp_path)
    assert health.judge(tmp_path, "watch", T0).status == "missing"
    heart.beat(30)
    assert health.judge(tmp_path, "watch", T0 + timedelta(seconds=60)).status == "ok"
    # three intervals, but at least one interval and a minute, before a silence is alarming
    assert health.judge(tmp_path, "watch", T0 + timedelta(seconds=89)).status == "ok"
    stale = health.judge(tmp_path, "watch", T0 + timedelta(seconds=91))
    assert stale.status == "stale"
    assert "expected every 30 s" in stale.detail

    clock[0] = T0 + timedelta(minutes=5)
    heart.beat(60, ["indexer unreachable: connection refused"])
    degraded = health.judge(tmp_path, "watch", clock[0])
    assert degraded.status == "degraded"
    assert "indexer unreachable" in degraded.detail
    assert "last fine" in degraded.detail

    heart.stop()
    assert health.judge(tmp_path, "watch", clock[0]).status == "stopped"


def test_the_worst_service_decides_the_exit_code(tmp_path: Path) -> None:
    def v(status: health.Status) -> health.Verdict:
        return health.Verdict(service="x", status=status, detail="")

    assert health.overall([v("ok"), v("ok")]) == 0
    assert health.overall([v("ok"), v("degraded")]) == 1
    assert health.overall([v("degraded"), v("stale")]) == 2
    assert health.overall([]) == 3


def test_a_problem_is_kept_short_and_the_file_private(tmp_path: Path) -> None:
    heart, _ = _heart(tmp_path, "chat")
    heart.beat(60, ["x" * 1000] * 9)
    saved = json.loads((tmp_path / "health" / "chat.json").read_text())
    assert len(saved["problems"]) == 5
    assert all(len(p) == health.PROBLEM_CHARS for p in saved["problems"])
    assert (tmp_path / "health" / "chat.json").stat().st_mode & 0o007 == 0


def test_the_command_speaks_nagios(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("SOCA_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("SOCA_MODE", "production")  # monitoring works on an unfit deployment too
    get_settings.cache_clear()
    runner = CliRunner()
    try:
        nothing = runner.invoke(app, ["health"])
        assert (nothing.exit_code, nothing.output.split(" - ")[0]) == (3, "UNKNOWN")
        health.Heart(tmp_path, "watch").beat(30)
        fine = runner.invoke(app, ["health"])
        assert fine.exit_code == 0
        assert fine.output.startswith("OK - watch ok")
        both = runner.invoke(app, ["health", "-s", "watch", "-s", "chat", "--json"])
        assert both.exit_code == 2
        assert json.loads(both.output)["services"]["chat"]["status"] == "missing"
        assert runner.invoke(app, ["health", "-s", "mail"]).exit_code == 3
    finally:
        get_settings.cache_clear()


def test_the_callback_server_answers_a_liveness_probe() -> None:
    from soc_assistant.chat.server import create_app

    answer = TestClient(create_app(object())).get("/healthz")  # type: ignore[arg-type]
    assert (answer.status_code, answer.json()) == (200, {"status": "ok"})
