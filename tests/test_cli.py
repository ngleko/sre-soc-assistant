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
