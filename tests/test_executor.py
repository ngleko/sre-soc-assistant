"""The lab executor against a fake Wazuh API and a fake indexer, as if the model were hostile."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import SecretStr

from soc_assistant.config import Settings
from soc_assistant.correlation import Incident
from soc_assistant.response.executor import (
    DryRun,
    ExecutorError,
    WazuhActiveResponse,
    blockable,
    executor_for,
)
from tests.test_session import run, session
from tests.test_triage import honeytoken_incident

AGENTS = [
    {"id": "000", "name": "wazuh.manager", "status": "active"},
    {"id": "001", "name": "srv-web-01", "status": "active"},
    {"id": "002", "name": "srv-ssh-01", "status": "active"},
]


class FakeWazuh:
    """The manager API: records what it was asked; its agents report through the indexer."""

    def __init__(self, reports: dict[str, str] | None = None, refuse: bool = False) -> None:
        self.requests: list[httpx.Request] = []
        self.reports = reports  # agent name -> last word of its soc-firewall line
        self.refuse = refuse
        self.alerts: list[dict[str, Any]] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if request.url.path == "/security/user/authenticate":
            return httpx.Response(200, json={"data": {"token": "t0ken"}})
        if request.url.path == "/agents":
            names = request.url.params["name"].split(",")
            items = [a for a in AGENTS if a["name"] in names or a["id"] == "000"]
            return httpx.Response(200, json={"data": {"affected_items": items}})
        if request.url.path == "/active-response":
            body = json.loads(request.content)
            verb, ip = body["arguments"][0], body["alert"]["data"]["srcip"]
            if self.refuse:
                return httpx.Response(
                    200, json={"data": {"total_failed_items": 1, "failed_items": ["x"]}}
                )
            ids = request.url.params["agents_list"].split(",")
            for agent in AGENTS:
                if agent["id"] in ids:
                    word = (self.reports or {}).get(
                        agent["name"], "active" if verb == "block" else "removed"
                    )
                    if word:
                        log = f"Dec 17 04:30:00 {agent['name']} soc-firewall[1]: {verb} {ip} {word}"
                        self.alerts.append({"agent": {"name": agent["name"]}, "full_log": log})
            return httpx.Response(200, json={"data": {"total_failed_items": 0}})
        return httpx.Response(404)  # pragma: no cover


class FakeIndexer:
    def __init__(self, api: FakeWazuh) -> None:
        self.api = api
        self.calls = 0

    def rule_alerts(self, rule_ids: Any, since: str) -> list[dict[str, Any]]:
        self.calls += 1
        return list(self.api.alerts)


def executor(api: FakeWazuh, **settings: Any) -> WazuhActiveResponse:
    config = Settings(
        _env_file=None,
        response_executor="wazuh",
        wazuh_api_password=SecretStr("pw"),
        response_verify_timeout_s=10,
        **settings,
    )
    now = [0.0]

    def sleep(seconds: float) -> None:
        now[0] += seconds

    return WazuhActiveResponse(
        config,
        http=httpx.Client(base_url="https://api", transport=httpx.MockTransport(api.handler)),
        indexer=FakeIndexer(api),  # type: ignore[arg-type]
        sleep=sleep,
        clock=lambda: now[0],
    )


def block(target: str = "ip:192.0.2.66", kind: str = "block_ip") -> dict[str, Any]:
    return {"kind": kind, "target": target}


def incident() -> Incident:
    return honeytoken_incident()  # hosts srv-web-01 and srv-ssh-01


def test_blockable_addresses() -> None:
    assert blockable("203.0.113.45")
    assert blockable("8.8.8.8")
    for refused in ("10.0.0.1", "172.30.0.11", "127.0.0.1", "100.64.1.1", "224.0.0.1", "::1"):
        assert not blockable(refused)
    assert not blockable("not-an-ip")


def test_a_block_is_sent_confirmed_and_undoable() -> None:
    api = FakeWazuh()
    result = executor(api).run(block(), incident())
    assert result["ok"], result
    assert result["confirmed"] == ["srv-ssh-01", "srv-web-01"]
    assert result["rollback"] == {
        "verb": "unblock",
        "ip": "192.0.2.66",
        "hosts": ["srv-ssh-01", "srv-web-01"],
    }
    sent = next(r for r in api.requests if r.url.path == "/active-response")
    assert sent.method == "PUT"
    assert sorted(sent.url.params["agents_list"].split(",")) == ["001", "002"]  # never 000
    assert json.loads(sent.content) == {
        "command": "!soc-firewall",
        "arguments": ["block"],
        "alert": {"data": {"srcip": "192.0.2.66"}},
    }
    assert sent.headers["Authorization"] == "Bearer t0ken"

    undone = executor(api).undo(result["rollback"], incident())
    assert undone["ok"], undone
    assert json.loads(api.requests[-1].content)["arguments"] == ["unblock"]


@pytest.mark.parametrize(
    ("action", "detail"),
    [
        (block("ip:10.0.0.5"), "not a public address"),
        (block("ip:172.30.0.11"), "not a public address"),
        (block("host:srv-web-01"), "needs an address"),
        (block("ip:192.0.2.66; reboot"), "not a public address"),
    ],
)
def test_it_refuses_what_a_compromised_model_could_ask(action: dict[str, Any], detail: str) -> None:
    api = FakeWazuh()
    result = executor(api).run(action, incident())
    assert not result["ok"]
    assert detail in result["detail"]
    assert not [r for r in api.requests if r.url.path == "/active-response"]


def test_every_other_kind_stays_manual() -> None:
    api = FakeWazuh()
    result = executor(api).run(block("host:srv-web-01", "isolate_host"), incident())
    assert result == {
        "ok": False,
        "manual": True,
        "detail": "no lab executor for isolate_host: to be done by hand",
    }
    assert api.requests == []


def test_an_agent_that_does_not_confirm_fails_the_action_but_keeps_the_undo() -> None:
    api = FakeWazuh(reports={"srv-ssh-01": ""})  # srv-ssh-01 never reports
    result = executor(api).run(block(), incident())
    assert not result["ok"]
    assert "not confirmed by srv-ssh-01" in result["detail"]
    assert result["confirmed"] == ["srv-web-01"]
    assert "rollback" in result


def test_an_agent_reporting_a_failure_fails_the_action() -> None:
    api = FakeWazuh(reports={"srv-web-01": "failed"})
    result = executor(api).run(block(), incident())
    assert not result["ok"]
    assert "srv-web-01" in result["detail"]


def test_a_refusal_by_the_manager_is_a_failure() -> None:
    result = executor(FakeWazuh(refuse=True)).run(block(), incident())
    assert not result["ok"]
    assert "the manager refused it" in result["detail"]
    assert "rollback" not in result


def test_an_unreachable_api_is_a_failure() -> None:
    def down(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused")

    config = Settings(_env_file=None, wazuh_api_password=SecretStr("pw"))
    ex = WazuhActiveResponse(
        config, http=httpx.Client(base_url="https://api", transport=httpx.MockTransport(down))
    )
    result = ex.run(block(), incident())
    assert not result["ok"]
    assert "not sent" in result["detail"]


def test_the_undo_only_touches_the_incidents_hosts() -> None:
    api = FakeWazuh()
    result = executor(api).undo(
        {"verb": "unblock", "ip": "192.0.2.66", "hosts": ["srv-db-01"]}, incident()
    )
    assert not result["ok"]
    assert "no active lab agent" in result["detail"]


def test_executor_for_and_its_settings(tmp_path: Path) -> None:
    assert isinstance(executor_for(Settings(_env_file=None)), DryRun)
    with pytest.raises(ExecutorError, match="SOCA_WAZUH_API_PASSWORD"):
        executor_for(Settings(_env_file=None, response_executor="wazuh"))
    with pytest.raises(ExecutorError, match="SOCA_WAZUH_API_CERT"):
        executor_for(
            Settings(_env_file=None, response_executor="wazuh", wazuh_api_password=SecretStr("p"))
        )


def test_a_session_runs_and_rolls_back_a_real_block(tmp_path: Path) -> None:
    api = FakeWazuh()
    with session(tmp_path, executor=executor(api)) as s:
        run(s)
        actions = {a["kind"]: a for a in s.state()["actions"]}
        assert actions["block_ip"]["status"] == "executed"
        assert actions["isolate_host"]["status"] == "manual"  # approved, to be done by hand
        step = actions["block_ip"]["step"]
        with pytest.raises(ValueError, match="nothing to undo"):
            s.rollback(actions["isolate_host"]["step"], by="alice")
        assert s.rollback(step, by="alice", note="false positive")["ok"]
        assert {a["kind"]: a["status"] for a in s.state()["actions"]}["block_ip"] == "rolled_back"
        with pytest.raises(ValueError, match="nothing to undo"):
            s.rollback(step, by="alice")
    last = [e for e in s.audit.entries() if e.event == "rollback"]
    assert len(last) == 1
    assert last[0].actor == "alice"
    assert last[0].data["note"] == "false positive"


def test_a_rollback_before_the_execution_fails(tmp_path: Path) -> None:
    with session(tmp_path) as s:
        s.start()
        with pytest.raises(ValueError, match="has not run yet"):
            s.rollback(2, by="alice")


def test_dry_run_undo(tmp_path: Path) -> None:
    assert DryRun().undo({"ip": "x"}, incident())["dry_run"]
