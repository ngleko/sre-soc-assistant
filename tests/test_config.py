import pytest
from pydantic import ValidationError

from soc_assistant.config import Settings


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
