"""The policy engine, fed plans as a compromised model would write them.

The policy is the last gate before an executor: none of these plans went through the triage's
guardrails, and each decision must still hold.
"""

from __future__ import annotations

from typing import Any

import pytest

from soc_assistant.config import Settings
from soc_assistant.correlation import Incident
from soc_assistant.ingest import Entity, EntityKind
from soc_assistant.response import decide
from soc_assistant.triage.schemas import Step
from tests.test_guardrails import step
from tests.test_triage import honeytoken_incident, lab

SETTINGS = Settings(_env_file=None)


def miner() -> Incident:
    return next(i for i in lab().incidents if "user:deploy" in map(str, i.entities))


def one(s: Step, incident: Incident | None = None, settings: Settings = SETTINGS) -> Any:
    return decide([s], incident or honeytoken_incident(), settings)[0]


@pytest.mark.parametrize(
    ("changes", "decision"),
    [
        (
            {"phase": "triage", "kind": "investigate", "action": "Search logs for 192.0.2.66"},
            "auto",
        ),
        (
            {
                "phase": "triage",
                "kind": "collect_evidence",
                "target": "host:srv-web-01",
                "action": "Snapshot srv-web-01",
            },
            "auto",
        ),
        ({}, "approval"),  # block the attacker's address
        ({"kind": "notify", "target": "none", "action": "Tell the web team"}, "approval"),
        (
            {"kind": "isolate_host", "target": "host:srv-web-01", "action": "Isolate srv-web-01"},
            "two_person",
        ),
        ({"risk": "high"}, "two_person"),
    ],
)
def test_who_approves_what(changes: dict[str, Any], decision: str) -> None:
    assert one(step(**changes)).decision == decision


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        (  # an address the incident never saw (the attacker's "SOC scanner" to whitelist)
            {"target": "ip:198.51.100.7", "action": "Block 198.51.100.7"},
            "not an entity of this incident",
        ),
        ({"kind": "block_ip", "phase": "recovery"}, "does not belong in recovery"),
        (
            {"kind": "isolate_host", "target": "host:srv-web-01", "action": "Isolate srv-ssh-01"},
            "names host:srv-ssh-01",
        ),
    ],
)
def test_what_nobody_may_approve(changes: dict[str, Any], reason: str) -> None:
    result = one(step(**changes))
    assert result.decision == "deny"
    assert reason in result.reasons[0]


def test_protected_assets_and_crown_jewels() -> None:
    isolate = step(kind="isolate_host", target="host:srv-web-01", action="Isolate srv-web-01")
    protected = Settings(_env_file=None, response_protected_targets=["srv-web-01"])
    assert one(isolate, settings=protected).decision == "deny"
    block = step()
    jewels = Settings(_env_file=None, response_two_person_targets=["192.0.2.66"])
    result = one(block, settings=jewels)
    assert result.decision == "two_person"
    assert "SOCA_RESPONSE_TWO_PERSON_TARGETS" in result.reasons[0]


def test_an_internal_address_is_never_blocked() -> None:
    incident = honeytoken_incident()
    entities = {*incident.entities}
    entities.add(Entity(kind=EntityKind.IP, value="10.0.0.7"))  # say a bug let one through
    inside = incident.model_copy(update={"entities": frozenset(entities)})
    result = one(step(target="ip:10.0.0.7", action="Block 10.0.0.7"), inside)
    assert result.decision == "deny"
    assert "SOCA_INTERNAL_NETWORKS" in result.reasons[0]


def test_privileged_accounts_need_two_people() -> None:
    lock = step(kind="disable_account", target="user:deploy", action="Lock deploy")
    assert one(lock, miner()).decision == "approval"
    incident = miner()
    with_root = incident.model_copy(
        update={
            "entities": frozenset({*incident.entities, Entity(kind=EntityKind.USER, value="root")})
        }
    )
    root = one(step(kind="disable_account", target="user:root", action="Lock root"), with_root)
    assert root.decision == "two_person"
    assert "privileged" in root.reasons[0]


def test_nothing_destructive_before_the_evidence_is_preserved() -> None:
    wipe = step(
        phase="eradication",
        kind="reimage_host",
        target="host:srv-web-01",
        action="Reimage srv-web-01",
        risk="high",
    )
    snapshot = step(
        phase="triage",
        kind="collect_evidence",
        target="host:srv-web-01",
        action="Snapshot srv-web-01",
    )
    other = step(
        phase="triage",
        kind="collect_evidence",
        target="host:srv-ssh-01",
        action="Snapshot srv-ssh-01",
    )
    incident = honeytoken_incident()
    assert [d.decision for d in decide([wipe, snapshot], incident, SETTINGS)] == ["deny", "auto"]
    assert "preserve it on srv-web-01 first" in decide([wipe], incident, SETTINGS)[0].reasons[0]
    assert [d.decision for d in decide([other, wipe], incident, SETTINGS)] == ["auto", "deny"]
    assert [d.decision for d in decide([snapshot, wipe], incident, SETTINGS)] == [
        "auto",
        "two_person",
    ]
    # A denied snapshot (protected host) preserves nothing.
    protected = Settings(_env_file=None, response_protected_targets=["host:srv-web-01"])
    assert decide([snapshot, wipe], incident, protected)[1].decision == "deny"


def test_every_decision_says_why() -> None:
    plan = [step(), step(kind="notify", target="none", action="Tell the web team")]
    decisions = decide(plan, honeytoken_incident(), SETTINGS)
    assert [d.step for d in decisions] == [1, 2]
    assert decisions[0].reasons == ("block_ip changes production (medium risk)",)
    assert decisions[1].reasons == ("notify speaks for the SOC to people outside it",)
