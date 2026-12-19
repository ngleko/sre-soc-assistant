"""socassist agents list: the scope as the API shows it to socassist, and each lock's state."""

from __future__ import annotations

import base64
import json
from typing import Any

import httpx
import pytest
from pydantic import SecretStr
from typer.testing import CliRunner

from soc_assistant.cli import app
from soc_assistant.config import Settings, get_settings
from soc_assistant.response import agents as scope_agents
from soc_assistant.response.agents import ScopeError, scope

AGENTS = [
    {"id": "000", "name": "soc-wazuh-01", "status": "active"},
    {
        "id": "001",
        "name": "web-01",
        "status": "active",
        "group": ["server"],
        "os": {"name": "Ubuntu", "version": "24.04.5 LTS"},
        "version": "Wazuh v4.14.11",
        "lastKeepAlive": "2026-12-19T22:10:04+00:00",
    },
    {"id": "002", "name": "laptop-01", "status": "active", "group": ["workstation"]},
    {"id": "003", "name": "db-01", "status": "disconnected", "group": ["server"]},
    {"id": "004", "name": "jump-01", "status": "active", "group": ["server"]},
]
# Wazuh's own setting is <disabled>: "yes" means the host refuses active response.
DISABLED = {"001": "yes", "002": "no", "004": "no"}


class FakeApi:
    def __init__(self, agents: list[dict[str, Any]], page: int = 500) -> None:
        self.agents = agents
        self.page = page
        self.config_calls: list[str] = []
        self.password = "pw"  # what the manager holds; the client always sends "pw"

    def handler(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/security/user/authenticate":
            expected = (
                "Basic " + base64.b64encode(f"soc-assistant:{self.password}".encode()).decode()
            )
            if request.headers["authorization"] != expected:
                return httpx.Response(401, json={"title": "Unauthorized"})
            return httpx.Response(200, json={"data": {"token": "t"}})
        assert request.headers["authorization"] == "Bearer t"
        if path == "/agents":
            offset = int(request.url.params["offset"])
            limit = min(int(request.url.params["limit"]), self.page)
            items = self.agents[offset : offset + limit]
            return httpx.Response(
                200,
                json={"data": {"affected_items": items, "total_affected_items": len(self.agents)}},
            )
        if path.endswith("/config/com/active-response"):
            agent_id = path.split("/")[2]
            self.config_calls.append(agent_id)
            if agent_id not in DISABLED:
                return httpx.Response(200, json={"error": 1, "message": "agent not connected"})
            return httpx.Response(
                200,
                json={"error": 0, "data": {"active-response": {"disabled": DISABLED[agent_id]}}},
            )
        return httpx.Response(404)  # pragma: no cover


def _settings(**values: Any) -> Settings:
    return Settings(_env_file=None, wazuh_api_password=SecretStr("pw"), **values)


def _client(api: FakeApi) -> httpx.Client:
    return httpx.Client(base_url="https://api", transport=httpx.MockTransport(api.handler))


def test_each_agent_with_its_locks_never_the_manager() -> None:
    api = FakeApi(AGENTS)
    agents = scope(
        _settings(
            response_protected_targets=["jump-01"], response_two_person_targets=["host:db-01"]
        ),
        http=_client(api),
    )
    by_name = {a.name: a for a in agents}
    assert list(by_name) == ["web-01", "laptop-01", "db-01", "jump-01"]  # never 000
    web = by_name["web-01"]
    assert (web.host_accepts, web.groups, web.os, web.version) == (
        False,
        ("server",),
        "Ubuntu 24.04.5 LTS",
        "v4.14.11",
    )
    assert web.can_act is False  # in scope, but the host says no
    assert by_name["laptop-01"].can_act is True
    # A disconnected agent cannot report its setting: unknown, and not asked.
    assert by_name["db-01"].host_accepts is None
    assert by_name["db-01"].two_person
    assert "003" not in api.config_calls
    # Protected: never a target, even in scope and consenting.
    assert by_name["jump-01"].host_accepts is True
    assert by_name["jump-01"].can_act is False


def test_every_page_is_read() -> None:
    many = [{"id": f"{i:03d}", "name": f"h{i}", "status": "never_connected"} for i in range(1, 8)]
    agents = scope(_settings(), http=_client(FakeApi(many, page=3)))
    assert [a.id for a in agents] == [f"{i:03d}" for i in range(1, 8)]


def test_no_account_means_no_scope() -> None:
    with pytest.raises(ScopeError, match="no API account, so no scope"):
        scope(Settings(_env_file=None))


def test_a_refused_password_is_said_plainly() -> None:
    api = FakeApi(AGENTS)
    api.password = "another"
    with pytest.raises(ScopeError, match="refused soc-assistant's password"):
        scope(_settings(), http=_client(api))


def test_an_unreachable_api_is_an_error_not_an_empty_scope() -> None:
    def down(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    client = httpx.Client(base_url="https://api", transport=httpx.MockTransport(down))
    with pytest.raises(ScopeError, match="could not be read"):
        scope(_settings(), http=client)


def test_the_command_shows_the_executor_switch(monkeypatch: pytest.MonkeyPatch) -> None:
    api = FakeApi(AGENTS)
    monkeypatch.setattr(scope_agents, "api_client", lambda settings: _client(api))
    monkeypatch.setenv("SOCA_WAZUH_API_PASSWORD", "pw")
    monkeypatch.setenv("SOCA_RESPONSE_PROTECTED_TARGETS", '["jump-01"]')
    get_settings.cache_clear()
    result = CliRunner().invoke(app, ["agents", "list", "--json"])
    assert result.exit_code == 0, result.output
    body = json.loads(result.output)
    assert body["executor"] == "dry_run"
    # laptop-01 alone: web-01's host says no, db-01 cannot report, jump-01 is protected.
    assert [a["name"] for a in body["agents"] if a["can_act"]] == ["laptop-01"]

    table = CliRunner().invoke(app, ["agents", "list"], env={"COLUMNS": "200"})
    assert table.exit_code == 0
    assert "only simulated" in table.output
    assert "4 agent(s) in scope" in table.output


def test_the_command_without_an_account(monkeypatch: pytest.MonkeyPatch) -> None:
    get_settings.cache_clear()
    result = CliRunner().invoke(app, ["agents", "list"])
    assert result.exit_code == 1
