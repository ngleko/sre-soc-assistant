"""Every test runs offline and ignores the developer's own settings.

The local ``.env`` holds real API keys (LLM server, VirusTotal, AbuseIPDB...) and the lab VM's
address: a test that read it would call real services with them. So the file is not read,
inherited ``SOCA_*`` variables are dropped, and the LLM host points at a name that cannot
resolve, so a call nobody mocked fails at once instead of reaching the VM. Local state (case
memory, audit log, embedding cache) goes to a temporary directory, never to ``.data``. Live tests
(``tests/test_live_*``) opt back in explicitly.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from soc_assistant.config import Settings, get_settings


@pytest.fixture(autouse=True)
def _isolated_settings(
    request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    if request.node.get_closest_marker("live"):
        return
    monkeypatch.setitem(Settings.model_config, "env_file", None)
    for name in [n for n in os.environ if n.startswith("SOCA_")]:
        monkeypatch.delenv(name)
    monkeypatch.setenv("SOCA_OLLAMA_HOST", "http://llm.invalid:11434")
    monkeypatch.setenv("SOCA_DATA_DIR", str(tmp_path / "data"))
    get_settings.cache_clear()
