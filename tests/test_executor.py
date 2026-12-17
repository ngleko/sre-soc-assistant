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
            assert "name" not in request.url.params  # a list there matches nothing for real
            names = [c.removeprefix("name=") for c in request.url.params["q"].split(",")]
            items = [a for a in AGENTS if a["name"] in names or a["id"] == "000"]
            return httpx.Response(200, json={"data": {"affected_items": items}})
        if request.url.path == "/active-response":
            body = json.loads(request.content)
            verb, data = body["arguments"][0], body["alert"]["data"]
            target = data.get("srcip") or data.get("dstuser") or data.get("file") or data["host"]
            if self.refuse:
                return httpx.Response(
                    200, json={"data": {"total_failed_items": 1, "failed_items": ["x"]}}
                )
            ids = request.url.params["agents_list"].split(",")
            for agent in AGENTS:
                if agent["id"] in ids:
                    undo = verb in ("unblock", "release", "enable", "restore")
                    word = (self.reports or {}).get(agent["name"], "removed" if undo else "active")
                    if word:
                        log = (
                            f"Dec 17 04:30:00 {agent['name']} soc-response[1]: "
                            f"{verb} {target} {word} (detail)"
                        )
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
        "kind": "block_ip",
        "verb": "unblock",
        "value": "192.0.2.66",
        "hosts": ["srv-ssh-01", "srv-web-01"],
    }
    sent = next(r for r in api.requests if r.url.path == "/active-response")
    assert sent.method == "PUT"
    assert sorted(sent.url.params["agents_list"].split(",")) == ["001", "002"]  # never 000
    assert json.loads(sent.content) == {
        "command": "!soc-response",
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


def test_kinds_without_a_script_stay_manual() -> None:
    api = FakeWazuh()
    for kind, target in (("reimage_host", "host:srv-web-01"), ("kill_process", "host:srv-web-01")):
        result = executor(api).run(block(target, kind), incident())
        assert result == {
            "ok": False,
            "manual": True,
            "detail": f"no executor for {kind}: to be done by hand",
        }
    assert api.requests == []


def test_automated_kinds_can_be_narrowed() -> None:
    api = FakeWazuh()
    ex = executor(api, response_automated_kinds=["block_ip"])
    assert ex.run(block("host:srv-web-01", "isolate_host"), incident())["manual"]
    assert ex.run(block(), incident())["ok"]


def sent(api: FakeWazuh) -> list[tuple[list[str], dict[str, Any]]]:
    """(agent ids, request body) of every active-response request, in order."""
    return [
        (sorted(r.url.params["agents_list"].split(",")), json.loads(r.content))
        for r in api.requests
        if r.url.path == "/active-response"
    ]


def test_isolation_targets_one_host_and_is_released() -> None:
    api = FakeWazuh()
    result = executor(api).run(block("host:srv-web-01", "isolate_host"), incident())
    assert result["ok"], result
    assert sent(api) == [
        (["001"], {"command": "!soc-response", "arguments": ["isolate"],
                   "alert": {"data": {"host": "srv-web-01"}}}),
    ]  # fmt: skip
    assert result["rollback"]["verb"] == "release"
    assert executor(api).undo(result["rollback"], incident())["ok"]
    assert sent(api)[-1][1]["arguments"] == ["release"]


def test_an_account_is_disabled_where_it_exists_and_enabled_back() -> None:
    api = FakeWazuh(reports={"srv-web-01": "absent"})  # no such account there
    result = executor(api).run(block("user:deploy", "disable_account"), incident())
    assert result["ok"], result
    assert "no such account on srv-web-01" in result["detail"]
    assert sent(api)[0] == (
        ["001", "002"],
        {"command": "!soc-response", "arguments": ["disable"],
         "alert": {"data": {"dstuser": "deploy"}}},
    )  # fmt: skip
    assert result["rollback"]["hosts"] == ["srv-ssh-01"]  # only where it was disabled
    assert executor(FakeWazuh()).undo(result["rollback"], incident())["ok"]


def test_an_account_absent_everywhere_is_a_failure() -> None:
    api = FakeWazuh(reports={"srv-web-01": "absent", "srv-ssh-01": "absent"})
    result = executor(api).run(block("user:deploy", "disable_account"), incident())
    assert not result["ok"]
    assert "rollback" not in result


def test_a_file_is_quarantined_on_its_host_and_restored() -> None:
    target = "file:srv-web-01:/srv/app/uploads/shell.php"
    api = FakeWazuh()
    result = executor(api).run(block(target, "quarantine_file"), incident())
    assert result["ok"], result
    assert sent(api) == [
        (["001"], {"command": "!soc-response", "arguments": ["quarantine"],
                   "alert": {"data": {"file": "/srv/app/uploads/shell.php"}}}),
    ]  # fmt: skip
    assert executor(api).undo(result["rollback"], incident())["ok"]
    assert sent(api)[-1][1]["arguments"] == ["restore"]


def test_evidence_is_collected_per_host_with_nothing_to_undo() -> None:
    api = FakeWazuh()
    result = executor(api).run(block("hash:" + "a" * 64, "collect_evidence"), incident())
    assert result["ok"], result
    assert "rollback" not in result
    assert sorted((ids[0], body["alert"]["data"]["host"]) for ids, body in sent(api)) == [
        ("001", "srv-web-01"),
        ("002", "srv-ssh-01"),
    ]
    api = FakeWazuh()
    executor(api).run(block("file:srv-web-01:/srv/app/x.php", "collect_evidence"), incident())
    assert sent(api)[0][1]["alert"]["data"] == {"host": "srv-web-01", "file": "/srv/app/x.php"}


@pytest.mark.parametrize(
    ("kind", "target", "detail"),
    [
        ("isolate_host", "host:wazuh.manager", "a host of the incident"),
        ("isolate_host", "ip:192.0.2.66", "a host of the incident"),
        ("disable_account", "user:root", "may disable"),
        ("disable_account", "user:deploy;reboot", "may disable"),
        ("disable_account", "user:deploy\n", "may disable"),
        ("quarantine_file", "file:srv-web-01:/srv/app/x.php\n", "may move"),
        ("disable_account", "host:srv-web-01", "may disable"),
        ("quarantine_file", "file:srv-web-01:/etc/shadow", "may move"),
        ("quarantine_file", "file:srv-web-01:/usr/bin/sshd", "may move"),
        ("quarantine_file", "file:srv-web-01:/srv/app/../../etc/passwd", "may move"),
        ("quarantine_file", "file:srv-web-01:/var/ossec/bin/wazuh-agentd", "may move"),
        ("quarantine_file", "file:srv-web-01:/srv/app/a file", "may move"),
        ("quarantine_file", "file:srv-db-01:/srv/app/x.php", "may move"),
        ("collect_evidence", "host:srv-db-01", "cannot act on"),
        ("collect_evidence", "user:deploy", "cannot act on"),
    ],
)
def test_targets_a_compromised_model_could_choose_are_refused(
    kind: str, target: str, detail: str
) -> None:
    api = FakeWazuh()
    result = executor(api).run(block(target, kind), incident())
    assert not result["ok"]
    assert detail in result["detail"]
    assert sent(api) == []


def test_a_tampered_undo_is_checked_again() -> None:
    api = FakeWazuh()
    hosts = ["srv-web-01"]
    for rollback in (
        {"kind": "block_ip", "verb": "unblock", "value": "10.0.0.1", "hosts": hosts},
        {"kind": "quarantine_file", "verb": "restore", "value": "/etc/shadow", "hosts": hosts},
        {"kind": "disable_account", "verb": "enable", "value": "root", "hosts": hosts},
        {"kind": "block_ip", "verb": "isolate", "value": "192.0.2.66", "hosts": hosts},
    ):
        assert not executor(api).undo(rollback, incident())["ok"]
    assert sent(api) == []


def test_an_undo_recorded_before_0_6_still_works() -> None:
    api = FakeWazuh()
    legacy = {"verb": "unblock", "ip": "192.0.2.66", "hosts": ["srv-web-01"]}
    assert executor(api).undo(legacy, incident())["ok"]
    assert sent(api)[0][1]["alert"]["data"] == {"srcip": "192.0.2.66"}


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
    assert "no active agent" in result["detail"]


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
        assert actions["collect_evidence"]["status"] == "executed"
        assert actions["block_ip"]["status"] == "executed"
        assert actions["isolate_host"]["status"] == "executed"
        assert actions["reimage_host"]["status"] == "manual"  # approved, to be done by hand
        step = actions["block_ip"]["step"]
        for nothing in ("reimage_host", "collect_evidence"):
            with pytest.raises(ValueError, match="nothing to undo"):
                s.rollback(actions[nothing]["step"], by="alice")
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
