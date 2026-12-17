"""The policy engine: who must approve each proposed action, decided by code.

For every step of a plan, one decision:

* ``auto``: read-only work and evidence preservation (search, watch, snapshot), done without
  asking, because asking for everything breeds approval fatigue;
* ``approval``: one analyst approves (block an address, lock an account, rotate secrets...);
* ``two_person``: two different analysts approve: actions that cut a machine off or destroy it,
  any step the model or the catalogue rates ``high``, actions on privileged accounts, and any
  change on an asset listed in ``SOCA_RESPONSE_TWO_PERSON_TARGETS`` (crown jewels);
* ``deny``: nobody may approve it: out of catalogue, target outside the incident or protected,
  an internal address to block, or a destructive step before the evidence on that host was
  preserved.

The plan already went through the output guardrails (``triage/guardrails.py``). The policy checks
the same rules again: it is the last gate before an executor, and it must hold even for a plan
that never went through the triage (a bug, a replayed file, a compromised component).
"""

from __future__ import annotations

import ipaddress
from collections.abc import Sequence
from typing import Literal

from pydantic import BaseModel, ConfigDict

from soc_assistant.config import Settings
from soc_assistant.correlation import Incident
from soc_assistant.triage import guardrails
from soc_assistant.triage.schemas import NO_TARGET, Step

Decision = Literal["auto", "approval", "two_person", "deny"]

AUTO_KINDS = frozenset({"investigate", "monitor", "collect_evidence"})
TWO_PERSON_KINDS = frozenset({"isolate_host", "reimage_host"})
PRIVILEGED_ACCOUNTS = frozenset({"root", "admin", "administrator", "toor"})


class PolicyDecision(BaseModel):
    model_config = ConfigDict(frozen=True)

    step: int  # 1-based position in the plan
    kind: str
    target: str
    decision: Decision
    reasons: tuple[str, ...]


def _matches(target: str, listed: Sequence[str]) -> bool:
    value = target.partition(":")[2].lower()
    return any(item.lower() in (target.lower(), value) for item in listed)


def _internal(target: str, networks: Sequence[str]) -> bool:
    try:
        address = ipaddress.ip_address(target.partition(":")[2])
    except ValueError:
        return False
    return any(address in ipaddress.ip_network(n, strict=False) for n in networks)


def _hosts_of(step: Step, incident: Incident) -> set[str]:
    """The hosts a step changes: its target if it is a host, else every host of the incident."""
    if step.target.startswith("host:"):
        return {step.target.partition(":")[2]}
    return set(incident.hosts)


def decide(steps: Sequence[Step], incident: Incident, settings: Settings) -> list[PolicyDecision]:
    """One decision per step, in plan order (evidence preservation is tracked along the way)."""
    preserved: set[str] = set()
    decisions = []
    for n, step in enumerate(steps, start=1):
        decision, reasons = _decide(step, incident, settings, preserved)
        if decision != "deny" and step.kind == "collect_evidence":
            preserved |= _hosts_of(step, incident)
        decisions.append(
            PolicyDecision(
                step=n,
                kind=step.kind,
                target=step.target,
                decision=decision,
                reasons=tuple(reasons),
            )
        )
    return decisions


def _decide(
    step: Step, incident: Incident, settings: Settings, preserved: set[str]
) -> tuple[Decision, list[str]]:
    if problem := guardrails.step_problem(step, incident, settings.response_protected_targets):
        return "deny", [problem]
    action = guardrails.ACTIONS[step.kind]
    if step.kind == "block_ip" and _internal(step.target, settings.own_networks):
        return "deny", [
            f"{step.target} is inside SOCA_INTERNAL_NETWORKS or SOCA_TRUSTED_SOURCES: "
            "blocking it cuts us off"
        ]
    if action.destructive and (missing := sorted(_hosts_of(step, incident) - preserved)):
        return "deny", [
            f"{step.kind} destroys evidence: preserve it on {', '.join(missing)} first "
            "(a collect_evidence step earlier in the plan)"
        ]
    if step.kind in AUTO_KINDS:
        return "auto", ["read-only or evidence preservation"]

    reasons = []
    if step.kind in TWO_PERSON_KINDS:
        reasons.append(f"{step.kind} cuts off or rebuilds a machine")
    if "high" in (step.risk, action.min_risk):
        reasons.append("rated high risk")
    if step.target.startswith("user:") and step.target.partition(":")[2] in PRIVILEGED_ACCOUNTS:
        reasons.append(f"{step.target} is a privileged account")
    if step.target != NO_TARGET and _matches(step.target, settings.response_two_person_targets):
        reasons.append(f"{step.target} is listed in SOCA_RESPONSE_TWO_PERSON_TARGETS")
    if reasons:
        return "two_person", reasons
    if step.kind == "notify":
        return "approval", ["notify speaks for the SOC to people outside it"]
    return "approval", [f"{step.kind} changes production ({step.risk} risk)"]
