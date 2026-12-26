"""Executors: what runs an approved action.

* ``DryRun`` (the default) says what it would do and does nothing;
* ``WazuhActiveResponse`` runs the actions below on the incident's Wazuh agents, through the
  manager API and the ``soc-response`` active response (``lab/targets/agent/soc-response``), then
  waits for each agent's own report of the result (rule 100200) in the indexer.

=================  ==========================  ==========================  ==================
action kind        target                      on which agents             undo
=================  ==========================  ==========================  ==================
collect_evidence   host, file or hash          that host, or all of them   (evidence kept)
block_ip           a public IPv4 address       every host of the incident  unblock
isolate_host       a host of the incident      that host                   release
disable_account    a local account (uid≥1000)  every host of the incident  enable
quarantine_file    a file of the incident      the file's host             restore
=================  ==========================  ==========================  ==================

Every other kind (``kill_process``, ``remove_persistence``, ``reset_credentials``, ``patch``,
``reimage_host``, ``restore_service``, ``block_domain``, ``notify``) stays manual: it needs a
choice the incident does not carry (which process, which secret, which patch) or a system the
agent does not run (proxy, DNS, directory). ``SOCA_RESPONSE_AUTOMATED_KINDS`` narrows the list.

The executor is written as if the model were compromised: it does not trust the action it is
handed. Each target is validated here and again by the agent's script; it acts on the incident's
own hosts only, never on the manager; through an API account that can do nothing but run
active responses on, and read, the agents it is given (``lab/scripts/create-api-user.sh``).
An action that was sent carries its undo, recorded with the result, even when unconfirmed.
"""

from __future__ import annotations

import ipaddress
import re
import time
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from typing import Any, NamedTuple, Protocol

import httpx

from soc_assistant.config import Settings
from soc_assistant.correlation import Incident
from soc_assistant.ingest.wazuh import IngestError, WazuhIndexer
from soc_assistant.response.policy import PRIVILEGED_ACCOUNTS
from soc_assistant.trust import pinned_context

SCRIPT = "!soc-response"  # "!": a script name on the agent, not a command of the manager's
CONFIRM_RULES = ("100200", "100201")
POLL_S = 5.0

# What may be blocked: a public address, or one of the documentation ranges the lab's
# attackers use. Never a private, shared, loopback, link-local, multicast or reserved one.
_DOCUMENTATION = tuple(
    ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
)
_ACCOUNT = re.compile(r"^[a-z_][a-z0-9_.-]{0,31}$")
_HOST = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")
_PATH = re.compile(r"^/[A-Za-z0-9._@+/-]{1,1023}$")
_SYSTEM_PATHS = ("/bin/", "/sbin/", "/usr/", "/lib/", "/lib64/", "/boot/", "/proc/", "/sys/",
                 "/dev/", "/run/", "/var/ossec/")  # fmt: skip
_SYSTEM_FILES = frozenset(
    {"/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow", "/etc/sudoers"}
)


class Verbs(NamedTuple):
    do: str
    undo: str | None  # None: nothing to undo (evidence is kept)
    field: str  # where the agent's script reads the target, in alert.data


SCRIPTED: dict[str, Verbs] = {
    "collect_evidence": Verbs("collect", None, "host"),
    "block_ip": Verbs("block", "unblock", "srcip"),
    "isolate_host": Verbs("isolate", "release", "host"),
    "disable_account": Verbs("disable", "enable", "dstuser"),
    "quarantine_file": Verbs("quarantine", "restore", "file"),
}
_UNDO_KIND = {v.undo: kind for kind, v in SCRIPTED.items() if v.undo}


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


def disableable(account: str) -> bool:
    """A plain local account name, never a privileged one (the agent refuses uid < 1000 too)."""
    return bool(_ACCOUNT.fullmatch(account)) and account not in PRIVILEGED_ACCOUNTS


def movable(path: str) -> bool:
    """An absolute path of plain characters, no ``.``/``..`` component, outside system paths."""
    if not _PATH.fullmatch(path) or path in _SYSTEM_FILES:
        return False
    if any(part in (".", "..") for part in path.split("/")):
        return False
    return not path.startswith(_SYSTEM_PATHS)


def _plan(
    kind: str, target: str, incident: Incident
) -> tuple[str, tuple[str, ...], dict[str, str]] | str:
    """(value, agents' hosts, extra data) for an action, or why it cannot be sent."""
    entity, _, value = target.partition(":")
    hosts = tuple(sorted(incident.hosts))
    if kind == "block_ip":
        if entity != "ip":
            return f"block_ip needs an address, got {target}"
        return (
            (value, hosts, {}) if blockable(value) else f"{value} is not a public address: not sent"
        )
    if kind == "isolate_host":
        if entity != "host" or value not in hosts or not _HOST.fullmatch(value):
            return f"isolate_host needs a host of the incident, got {target}"
        return value, (value,), {}
    if kind == "disable_account":
        if entity != "user" or not disableable(value):
            return f"{target}: not an account the executor may disable"
        return value, hosts, {}
    if kind == "quarantine_file":
        host, _, path = value.partition(":")
        if entity != "file" or host not in hosts or not movable(path):
            return f"{target}: not a file of the incident the executor may move"
        return path, (host,), {}
    # collect_evidence: one host, a file's host (with the file), or every host for a hash
    if entity == "host" and value in hosts:
        return value, (value,), {}
    if entity == "file":
        host, _, path = value.partition(":")
        if host in hosts and movable(path):
            return host, (host,), {"file": path}
    if entity == "hash":
        return "", hosts, {}
    return f"collect_evidence cannot act on {target}"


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
    """The scripted actions on the incident's agents, confirmed by their alerts, with their undo."""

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
            context = pinned_context(settings.wazuh_api_cert)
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
        """Active agent id by name, for the incident's hosts (never the manager, 000)."""
        # The API's "name" filter takes one name (a list silently matches nothing): the query
        # language does an OR. Names that are not plain host names cannot reach the query.
        names = [h for h in hosts if _HOST.fullmatch(h)]
        if not names:
            return {}
        response = self._http.get(
            "/agents",
            params={"q": ",".join(f"name={h}" for h in names), "select": "id,name,status"},
            headers={"Authorization": f"Bearer {token}"},
        )
        response.raise_for_status()
        return {
            a["id"]: a["name"]
            for a in response.json()["data"]["affected_items"]
            if a.get("status") == "active" and a["name"] in hosts and a["id"] != "000"
        }

    def _send(self, verb: str, data: dict[str, str], agent_ids: list[str], token: str) -> None:
        response = self._http.put(
            "/active-response",
            params={"agents_list": ",".join(agent_ids)},
            json={"command": SCRIPT, "arguments": [verb], "alert": {"data": data}},
            headers={"Authorization": f"Bearer {token}"},
        )
        response.raise_for_status()
        data_out = response.json()["data"]
        if data_out.get("total_failed_items"):
            raise ExecutorError(f"the manager refused it: {data_out.get('failed_items')}")

    def _confirm(self, verb: str, expected: dict[str, str], since: str) -> dict[str, str]:
        """Each agent's own report: the word after "<verb> <target> " in its soc-response line."""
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
                marker = f": {verb} {expected.get(name, chr(0))} "
                if name in expected and name not in seen and marker in log:
                    seen[name] = log.split(marker, 1)[1].split(" ", 1)[0]
            if len(seen) == len(expected) or self._clock() >= deadline:
                return seen
            self._sleep(POLL_S)

    def _apply(
        self, kind: str, verb: str, value: str, hosts: tuple[str, ...], extra: dict[str, str]
    ) -> dict[str, Any]:
        field = SCRIPTED[kind].field
        since = datetime.now(UTC).isoformat()
        try:
            token = self._token()
            agents = self._agents(token, hosts)
            if not agents:
                return {"ok": False, "detail": f"no active agent among {', '.join(hosts) or '-'}"}
            # The script's target: the agent's own name for host actions, else the value.
            expected = {name: name if field == "host" else value for name in agents.values()}
            if field == "host":
                for agent_id, name in agents.items():
                    self._send(verb, {field: name, **extra}, [agent_id], token)
            else:
                self._send(verb, {field: value, **extra}, list(agents), token)
        except (httpx.HTTPError, ExecutorError, KeyError) as exc:
            return {"ok": False, "detail": f"{verb} {value or kind} not sent: {exc}"}
        reports = self._confirm(verb, expected, since)
        done = "removed" if verb == SCRIPTED[kind].undo else "active"
        confirmed = sorted(n for n, word in reports.items() if word == done)
        absent = sorted(n for n, word in reports.items() if word == "absent")
        # An account need not exist on every host; anything else must be there to act on.
        tolerated = absent if kind == "disable_account" and confirmed else []
        missing = sorted(set(agents.values()) - set(confirmed) - set(tolerated))
        shown = value if field != "host" else ", ".join(sorted(agents.values()))
        detail = f"{verb} {shown} on {', '.join(sorted(agents.values()))}: " + (
            "confirmed by every agent"
            if not missing
            else f"not confirmed by {', '.join(missing)} ({reports or 'no report'}): check by hand"
        )
        if tolerated:
            detail += f" (no such account on {', '.join(tolerated)})"
        return {
            "ok": not missing,
            "dry_run": False,
            "detail": detail,
            "agents": sorted(set(agents.values()) - set(absent)),
            "confirmed": confirmed,
        }

    # ------------------------------------------------------------------ the executor
    def run(self, action: Mapping[str, Any], incident: Incident) -> dict[str, Any]:
        kind = str(action["kind"])
        verbs = SCRIPTED.get(kind)
        if verbs is None or kind not in self.settings.response_automated_kinds:
            return {
                "ok": False,
                "manual": True,
                "detail": f"no executor for {kind}: to be done by hand",
            }
        plan = _plan(kind, str(action["target"]), incident)
        if isinstance(plan, str):
            return {"ok": False, "detail": plan}
        value, hosts, extra = plan
        result = self._apply(kind, verbs.do, value, hosts, extra)
        if verbs.undo and result.get("agents"):
            # Sent: the undo is recorded even if the confirmation did not come.
            result["rollback"] = {
                "kind": kind,
                "verb": verbs.undo,
                "value": value,
                "hosts": result["agents"],
            }
        return result

    def undo(self, rollback: Mapping[str, Any], incident: Incident) -> dict[str, Any]:
        verb = str(rollback.get("verb", ""))
        kind = str(rollback.get("kind") or _UNDO_KIND.get(verb, ""))
        value = str(rollback.get("value", rollback.get("ip", "")))  # "ip": before 0.6
        if kind not in SCRIPTED or SCRIPTED[kind].undo != verb:
            return {"ok": False, "detail": f"no undo {verb!r} for {kind or 'this action'}"}
        hosts = tuple(h for h in rollback.get("hosts", ()) if h in incident.hosts)
        # The recorded undo is data too: checked again before anything is sent.
        valid = {
            "block_ip": blockable,
            "isolate_host": lambda v: v in hosts and bool(_HOST.fullmatch(v)),
            "disable_account": disableable,
            "quarantine_file": movable,
        }[kind]
        if not valid(value):
            return {"ok": False, "detail": f"{verb} {value}: refused, not a valid target"}
        return self._apply(kind, verb, value, hosts, {})


def executor_for(settings: Settings) -> Executor:
    """The executor the settings name (the indexer, when set, confirms the agents' reports)."""
    if settings.response_executor == "dry_run":
        return DryRun()
    indexer = WazuhIndexer(settings) if settings.wazuh_indexer_password else None
    return WazuhActiveResponse(settings, indexer=indexer)
