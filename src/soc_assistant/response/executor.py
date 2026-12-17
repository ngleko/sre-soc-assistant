"""Executors: what runs an approved action.

* ``DryRun`` (the default) says what it would do and does nothing;
* ``WazuhActiveResponse`` runs ``block_ip`` on the lab's agents through the Wazuh manager API
  (the ``soc-firewall`` active response of ``lab/targets/agent/``), then waits for each agent's
  confirmation alert (rule 100200) in the indexer. Every other kind of action stays manual.

The executor is written as if the model were compromised: it does not trust the action it is
handed. It accepts one kind, a public address only (the lab agents' own script refuses the same
ranges again), the incident's own hosts only, and an API account that can do nothing but run
active responses on, and read, the two lab agents (``lab/scripts/create-api-user.sh``).
Each block carries its undo, recorded with the result.
"""

from __future__ import annotations

import ipaddress
import ssl
import time
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from typing import Any, Protocol

import httpx

from soc_assistant.config import Settings
from soc_assistant.correlation import Incident
from soc_assistant.ingest.wazuh import IngestError, WazuhIndexer

SCRIPT = "!soc-firewall"  # "!": a script name on the agent, not a command of the manager's
CONFIRM_RULES = ("100200", "100201")
POLL_S = 5.0

# What the lab may block: a public address, or one of the documentation ranges the lab's
# attackers use. Never a private, shared, loopback, link-local, multicast or reserved one.
_DOCUMENTATION = tuple(
    ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
)


class Executor(Protocol):
    def run(self, action: Mapping[str, Any], incident: Incident) -> dict[str, Any]: ...

    def undo(self, rollback: Mapping[str, Any], incident: Incident) -> dict[str, Any]: ...


def blockable(value: str) -> bool:
    """A public IPv4 address (documentation ranges included, for the lab)."""
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    if ip.version != 4:
        return False
    if ip.is_multicast or ip.is_reserved:  # Python counts 224.0.0.0/4 as global
        return False
    return ip.is_global or any(ip in net for net in _DOCUMENTATION)


class DryRun:
    """Says what would be done and does nothing."""

    def run(self, action: Mapping[str, Any], incident: Incident) -> dict[str, Any]:
        return {
            "ok": True,
            "dry_run": True,
            "detail": f"dry run: would {action['kind']} {action['target']}",
        }

    def undo(self, rollback: Mapping[str, Any], incident: Incident) -> dict[str, Any]:
        return {"ok": True, "dry_run": True, "detail": f"dry run: would undo {rollback}"}


class ExecutorError(RuntimeError):
    pass


class WazuhActiveResponse:
    """``block_ip`` on the incident's lab agents, confirmed by their alerts, with its undo."""

    def __init__(
        self,
        settings: Settings,
        http: httpx.Client | None = None,
        indexer: WazuhIndexer | None = None,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.settings = settings
        if http is None:
            if settings.wazuh_api_password is None:
                raise ExecutorError("SOCA_WAZUH_API_PASSWORD is not set")
            if settings.wazuh_api_cert is None:
                raise ExecutorError("SOCA_WAZUH_API_CERT is not set (make wazuh-api-cert)")
            # Pin the API's self-signed certificate: it is its own authority.
            context = ssl.create_default_context(cafile=settings.wazuh_api_cert)
            http = httpx.Client(base_url=str(settings.wazuh_api_url), verify=context, timeout=30)
        self._http = http
        self._indexer = indexer
        self._sleep = sleep
        self._clock = clock

    # ------------------------------------------------------------------ the API
    def _token(self) -> str:
        password = self.settings.wazuh_api_password
        response = self._http.post(
            "/security/user/authenticate",
            auth=(self.settings.wazuh_api_user, password.get_secret_value() if password else ""),
        )
        response.raise_for_status()
        return str(response.json()["data"]["token"])

    def _agents(self, token: str, hosts: tuple[str, ...]) -> dict[str, str]:
        """Active agent id by name, for the incident's hosts."""
        response = self._http.get(
            "/agents",
            params={"name": ",".join(hosts), "select": "id,name,status"},
            headers={"Authorization": f"Bearer {token}"},
        )
        response.raise_for_status()
        return {
            a["id"]: a["name"]
            for a in response.json()["data"]["affected_items"]
            if a.get("status") == "active" and a["name"] in hosts and a["id"] != "000"
        }

    def _send(self, verb: str, ip: str, agents: dict[str, str], token: str) -> None:
        response = self._http.put(
            "/active-response",
            params={"agents_list": ",".join(agents)},
            json={"command": SCRIPT, "arguments": [verb], "alert": {"data": {"srcip": ip}}},
            headers={"Authorization": f"Bearer {token}"},
        )
        response.raise_for_status()
        data = response.json()["data"]
        if data.get("total_failed_items"):
            raise ExecutorError(f"the manager refused it: {data.get('failed_items')}")

    def _confirm(self, verb: str, ip: str, agents: dict[str, str], since: str) -> dict[str, str]:
        """Each agent's own report of what it did ("active", "removed", "failed"...)."""
        if self._indexer is None:
            return {}
        seen: dict[str, str] = {}
        deadline = self._clock() + self.settings.response_verify_timeout_s
        while True:
            try:
                alerts = self._indexer.rule_alerts(CONFIRM_RULES, since)
            except IngestError:
                alerts = []
            for alert in alerts:
                name = alert.get("agent", {}).get("name")
                log = str(alert.get("full_log", ""))
                if name in agents.values() and name not in seen and f"{verb} {ip} " in log:
                    seen[name] = log.rsplit(" ", 1)[-1]
            if len(seen) == len(agents) or self._clock() >= deadline:
                return seen
            self._sleep(POLL_S)

    def _apply(self, verb: str, ip: str, hosts: tuple[str, ...]) -> dict[str, Any]:
        if not blockable(ip):
            return {"ok": False, "detail": f"{ip} is not a public address: not sent"}
        since = datetime.now(UTC).isoformat()
        try:
            token = self._token()
            agents = self._agents(token, hosts)
            if not agents:
                return {"ok": False, "detail": f"no active lab agent among {', '.join(hosts)}"}
            self._send(verb, ip, agents, token)
        except (httpx.HTTPError, ExecutorError, KeyError) as exc:
            return {"ok": False, "detail": f"{verb} {ip} not sent: {exc}"}
        reports = self._confirm(verb, ip, agents, since)
        expected = "active" if verb == "block" else "removed"
        confirmed = sorted(name for name, word in reports.items() if word == expected)
        missing = sorted(set(agents.values()) - set(confirmed))
        detail = f"{verb} {ip} on {', '.join(sorted(agents.values()))}: " + (
            "confirmed by every agent"
            if not missing
            else f"not confirmed by {', '.join(missing)} ({reports or 'no report'}): check by hand"
        )
        return {
            "ok": not missing,
            "dry_run": False,
            "detail": detail,
            "agents": sorted(agents.values()),
            "confirmed": confirmed,
        }

    # ------------------------------------------------------------------ the executor
    def run(self, action: Mapping[str, Any], incident: Incident) -> dict[str, Any]:
        if action["kind"] != "block_ip":
            return {
                "ok": False,
                "manual": True,
                "detail": f"no lab executor for {action['kind']}: to be done by hand",
            }
        kind, _, ip = str(action["target"]).partition(":")
        if kind != "ip":
            return {"ok": False, "detail": f"block_ip needs an address, got {action['target']}"}
        result = self._apply("block", ip, tuple(sorted(incident.hosts)))
        if result.get("agents"):
            # Sent: the undo is recorded even if the confirmation did not come.
            result["rollback"] = {"verb": "unblock", "ip": ip, "hosts": result["agents"]}
        return result

    def undo(self, rollback: Mapping[str, Any], incident: Incident) -> dict[str, Any]:
        hosts = tuple(h for h in rollback.get("hosts", ()) if h in incident.hosts)
        return self._apply("unblock", str(rollback.get("ip", "")), hosts)


def executor_for(settings: Settings) -> Executor:
    """The executor the settings name (the indexer, when set, confirms the agents' reports)."""
    if settings.response_executor == "dry_run":
        return DryRun()
    indexer = WazuhIndexer(settings) if settings.wazuh_indexer_password else None
    return WazuhActiveResponse(settings, indexer=indexer)
