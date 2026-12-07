import json
from pathlib import Path

import respx
from typer.testing import CliRunner

from soc_assistant import __version__
from soc_assistant.cli import app
from soc_assistant.config import get_settings

runner = CliRunner()


def test_version() -> None:
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0
    assert __version__ in result.output


@respx.mock
def test_doctor_reports_missing_model(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("SOCA_OLLAMA_HOST", "http://ollama.test")
    get_settings.cache_clear()
    respx.get("http://ollama.test/api/tags").respond(json={"models": [{"name": "qwen2.5:7b"}]})
    result = runner.invoke(app, ["doctor"])
    get_settings.cache_clear()
    assert result.exit_code == 1
    assert "missing" in result.output
    assert "bge-m3" in result.output


@respx.mock
def test_doctor_unreachable(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    import httpx

    monkeypatch.setenv("SOCA_OLLAMA_HOST", "http://ollama.test")
    get_settings.cache_clear()
    respx.get("http://ollama.test/api/tags").mock(side_effect=httpx.ConnectError("refused"))
    result = runner.invoke(app, ["doctor"])
    get_settings.cache_clear()
    assert result.exit_code == 1
    assert "tunnel" in result.output


def test_incidents_from_fixtures() -> None:
    result = runner.invoke(app, ["incidents", "--fixtures", "tests/fixtures/wazuh", "--detail"])
    assert result.exit_code == 0, result.output
    text = " ".join(result.output.split())  # Rich wraps lines at the test terminal's width
    assert "-> 2 incident(s)" in text
    assert "Why these signals were grouped" in text


def test_incidents_as_json() -> None:
    result = runner.invoke(app, ["incidents", "-f", "tests/fixtures/wazuh", "--json"])
    assert result.exit_code == 0
    incidents = json.loads(result.output)
    assert {i["severity"] for i in incidents} == {"critical"}
    assert all(s["event_ids"] for i in incidents for s in i["signals"])


def test_incidents_report_ingest_errors(tmp_path: Path) -> None:
    result = runner.invoke(app, ["incidents", "-f", str(tmp_path)])
    assert result.exit_code == 1
    assert "Cannot read events" in result.output
