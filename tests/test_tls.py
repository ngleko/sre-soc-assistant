"""Encryption between the war room and socassist: settings, production checks, the server."""

from __future__ import annotations

import shutil
import ssl
import subprocess
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from soc_assistant import cli
from soc_assistant.config import Settings

FIT = {"audit_key": "a" * 32, "wazuh_indexer_user": "reader", "retention_days": 30}


def _problems(**kw: Any) -> list[str]:
    return Settings(_env_file=None, llm_provider="ollama", **FIT, **kw).production_problems()


def test_the_certificate_and_its_key_go_together_with_an_https_url(tmp_path: Path) -> None:
    with pytest.raises(ValidationError, match="go together"):
        Settings(_env_file=None, chat_tls_cert=tmp_path / "c.pem")
    with pytest.raises(ValidationError, match="must start with https://"):
        Settings(_env_file=None, chat_tls_cert=tmp_path / "c", chat_tls_key=tmp_path / "k")


def test_production_refuses_secrets_and_decisions_in_clear(tmp_path: Path) -> None:
    war_room = {"chat_token": "t", "data_dir": tmp_path}
    found = _problems(
        chat_url="http://chat.example:8065",
        chat_callback_url="http://soc-assistant:8090",
        wazuh_indexer_url="http://siem.example:9200",
        **war_room,
    )
    assert [p.split(" ")[0] for p in found] == [
        "SOCA_WAZUH_INDEXER_URL",
        "SOCA_CHAT_URL",
        "SOCA_CHAT_CALLBACK_URL",
    ]
    # loopback never reaches a network; a proxy in front of chat serve is https too
    assert (
        _problems(
            chat_url="http://127.0.0.1:8065",
            chat_callback_url="https://soc-assistant.example",
            **war_room,
        )
        == []
    )
    assert _problems(chat_url="http://chat.example", data_dir=tmp_path) == []  # no war room


def _certificate(tmp_path: Path) -> tuple[Path, Path]:
    if shutil.which("openssl") is None:
        pytest.skip("openssl is not installed")
    cert, key = tmp_path / "chat.pem", tmp_path / "chat.key"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
         "-nodes", "-keyout", str(key), "-out", str(cert), "-days", "1", "-subj", "/CN=t"],
        check=True,
        capture_output=True,
    )  # fmt: skip
    return cert, key


def test_a_readable_key_is_a_production_problem(tmp_path: Path) -> None:
    cert, key = _certificate(tmp_path)
    key.chmod(0o644)
    tls = {"chat_tls_cert": cert, "chat_tls_key": key, "chat_token": "t", "data_dir": tmp_path}
    assert any("readable by other accounts" in p for p in _problems(
        chat_url="https://chat.example", chat_callback_url="https://soc-assistant:8090", **tls
    ))  # fmt: skip


def test_the_server_floors_tls_at_1_2(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    cert, key = _certificate(tmp_path)
    seen: dict[str, Any] = {}
    monkeypatch.setattr("uvicorn.Server.run", lambda server: seen.update(config=server.config))
    s = Settings(
        _env_file=None,
        chat_listen="127.0.0.1",
        chat_tls_cert=cert,
        chat_tls_key=key,
        chat_callback_url="https://soc-assistant:8090",
    )
    cli.serve_http(object(), s)
    context = seen["config"].ssl
    assert isinstance(context, ssl.SSLContext)
    assert context.minimum_version == ssl.TLSVersion.TLSv1_2
    assert all("GCM" in c["name"] or "CHACHA20" in c["name"] for c in context.get_ciphers())

    plain = Settings(_env_file=None, chat_listen="127.0.0.1")
    cli.serve_http(object(), plain)
    assert seen["config"].ssl is None  # plain HTTP: a TLS proxy may sit in front
