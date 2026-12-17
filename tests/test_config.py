import pytest
from pydantic import ValidationError

from soc_assistant.config import Settings, get_settings


def test_defaults_target_local_qwen() -> None:
    settings = Settings(_env_file=None)
    assert settings.llm_model == "qwen3:30b-a3b"
    assert settings.llm_think is False
    assert settings.llm_prompt_suffix == "/no_think"
    assert settings.num_ctx >= 8192
    assert settings.temperature == 0.0


def test_env_override(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SOCA_NUM_CTX", "16384")
    assert Settings(_env_file=None).num_ctx == 16384


def test_tiny_context_window_is_rejected() -> None:
    with pytest.raises(ValidationError):
        Settings(_env_file=None, num_ctx=512)


@pytest.mark.parametrize("raw", ["", "null", "None"])
def test_think_flag_can_be_left_out(monkeypatch: pytest.MonkeyPatch, raw: str) -> None:
    monkeypatch.setenv("SOCA_LLM_THINK", raw)
    assert Settings(_env_file=None).llm_think is None


def test_soca_home_makes_the_command_work_from_anywhere(monkeypatch, tmp_path) -> None:  # type: ignore[no-untyped-def]
    deployment = tmp_path / "deployment"
    deployment.mkdir()
    (deployment / ".env").write_text("SOCA_CHAT_TEAM=blue\nSOCA_KNOWLEDGE_DIR=kb\n")
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)
    monkeypatch.setitem(Settings.model_config, "env_file", ".env")  # as outside the tests
    monkeypatch.delenv("SOCA_DATA_DIR")
    monkeypatch.setenv("SOCA_HOME", str(deployment))
    get_settings.cache_clear()
    settings = get_settings()
    assert settings.chat_team == "blue"  # the deployment's .env, not the current directory's
    assert settings.knowledge_dir == deployment / "kb"
    assert settings.data_dir == deployment / ".data"
    monkeypatch.delenv("SOCA_HOME")
    get_settings.cache_clear()
    assert get_settings().data_dir == elsewhere / ".data"  # no SOCA_HOME: the current directory
    get_settings.cache_clear()
