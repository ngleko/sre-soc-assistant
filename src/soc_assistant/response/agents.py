"""What socassist may act on: the agents in its Wazuh API scope, and whether each one consents.

An action on a host needs three locks open, held by different people:

1. the host accepts active response (its own agent setting: the host's owner decides);
2. the host is in socassist's scope (the ``soc-assistant`` API account: the SOC's lead decides,
   as code, with the administrator's credential, never from socassist's server);
3. the executor is switched on (``SOCA_RESPONSE_EXECUTOR=wazuh``; otherwise a dry run).

and then a human approval of each action. This module only reads, with socassist's own account:
the API shows it the agents in its scope and nothing else, and each agent reports its running
configuration, so lock 1 is what the host applies, not what an inventory says.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import httpx

from soc_assistant.config import Settings
from soc_assistant.response.policy import _matches
from soc_assistant.trust import pinned_context

PAGE = 500


class ScopeError(RuntimeError):
    pass


@dataclass(frozen=True)
class ScopedAgent:
    id: str
    name: str
    status: str
    groups: tuple[str, ...]
    os: str
    version: str
    last_keepalive: str
    # Lock 1, as the agent itself reports it; None when it cannot say (not connected).
    host_accepts: bool | None
    protected: bool
    two_person: bool

    @property
    def can_act(self) -> bool:
        """Locks 1 and 2 open, and not a protected target (lock 3 is the executor's switch)."""
        return self.host_accepts is True and self.status == "active" and not self.protected

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "status": self.status,
            "groups": list(self.groups),
            "os": self.os,
            "version": self.version,
            "last_keepalive": self.last_keepalive,
            "host_accepts_active_response": self.host_accepts,
            "protected": self.protected,
            "two_person": self.two_person,
            "can_act": self.can_act,
        }


def api_client(settings: Settings) -> httpx.Client:
    """The Wazuh API, its certificate checked against the pinned authority."""
    if settings.wazuh_api_password is None:
        raise ScopeError(
            "SOCA_WAZUH_API_PASSWORD is not set: socassist has no API account, so no scope "
            "(it cannot act on any agent)"
        )
    if settings.wazuh_api_cert is None:
        raise ScopeError("SOCA_WAZUH_API_CERT is not set: the API's authority must be pinned")
    context = pinned_context(settings.wazuh_api_cert)
    return httpx.Client(base_url=str(settings.wazuh_api_url), verify=context, timeout=30)


def _token(http: httpx.Client, settings: Settings) -> str:
    password = settings.wazuh_api_password
    response = http.post(
        "/security/user/authenticate",
        auth=(settings.wazuh_api_user, password.get_secret_value() if password else ""),
    )
    if response.status_code == 401:
        raise ScopeError(f"the API refused {settings.wazuh_api_user}'s password (or no account)")
    response.raise_for_status()
    return str(response.json()["data"]["token"])


def _host_accepts(http: httpx.Client, headers: dict[str, str], agent_id: str) -> bool | None:
    """The agent's running active-response setting, or None if it cannot report it."""
    response = http.get(f"/agents/{agent_id}/config/com/active-response", headers=headers)
    if response.status_code != 200:
        return None
    body = response.json()
    if body.get("error"):
        return None
    disabled = body.get("data", {}).get("active-response", {}).get("disabled")
    if disabled not in ("yes", "no"):
        return None
    return bool(disabled == "no")


def scope(settings: Settings, http: httpx.Client | None = None) -> list[ScopedAgent]:
    """The agents socassist's API account may act on, with each lock's state, by id."""
    own = http is None
    client = api_client(settings) if http is None else http
    try:
        headers = {"Authorization": f"Bearer {_token(client, settings)}"}
        items: list[dict[str, Any]] = []
        while True:
            response = client.get(
                "/agents",
                params={
                    "select": "id,name,status,group,os.name,os.version,version,lastKeepAlive",
                    "limit": PAGE,
                    "offset": len(items),
                    "sort": "+id",
                },
                headers=headers,
            )
            response.raise_for_status()
            data = response.json()["data"]
            items.extend(data["affected_items"])
            if not data["affected_items"] or len(items) >= data["total_affected_items"]:
                break
        agents = []
        for item in items:
            if item["id"] == "000":  # the manager itself: never a target
                continue
            name = str(item.get("name", ""))
            os_info = item.get("os") or {}
            status = str(item.get("status", "unknown"))
            agents.append(
                ScopedAgent(
                    id=str(item["id"]),
                    name=name,
                    status=status,
                    groups=tuple(item.get("group") or ()),
                    os=" ".join(str(v) for v in (os_info.get("name"), os_info.get("version")) if v),
                    version=str(item.get("version", "")).removeprefix("Wazuh "),
                    last_keepalive=str(item.get("lastKeepAlive", "")),
                    host_accepts=(
                        _host_accepts(client, headers, str(item["id"]))
                        if status == "active"
                        else None
                    ),
                    protected=_matches(f"host:{name}", settings.response_protected_targets),
                    two_person=_matches(f"host:{name}", settings.response_two_person_targets),
                )
            )
        return agents
    except (httpx.HTTPError, KeyError, ValueError) as exc:
        raise ScopeError(f"the Wazuh API could not be read: {exc}") from exc
    finally:
        if own:
            client.close()
