"""Offline checks of the lab scenarios and of the Wazuh recordings made from them."""

from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCENARIOS = sorted((ROOT / "lab" / "replay" / "scenarios").glob("*.json"))
FIXTURES = ROOT / "tests" / "fixtures" / "wazuh"
BENIGN_FIXTURES = ROOT / "tests" / "fixtures" / "wazuh-benign"  # never mixed with the attacks
LAB_NETWORK = ipaddress.ip_network("172.30.0.0/24")
# Documentation ranges only (RFC 5737): replayed telemetry must never name a real host.
DOC_NETWORKS = [
    ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
]
TECHNIQUE = re.compile(r"^T\d{4}(\.\d{3})?$")
IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
DOMAIN = re.compile(r"\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.example\b")


def _load(path: Path) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(path.read_text())
    return data


def _jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def test_there_are_scenarios() -> None:
    assert len(SCENARIOS) >= 5


@pytest.mark.parametrize("path", SCENARIOS, ids=lambda p: p.stem)
def test_scenario_is_well_formed(path: Path) -> None:
    scenario = _load(path)
    assert scenario["id"] == path.stem
    truth = scenario["ground_truth"]
    assert truth["classification"] in {"security", "reliability", "benign"}
    benign = truth["classification"] == "benign"
    assert benign == path.stem.startswith("benign-")
    assert bool(truth["attack_techniques"]) != benign  # an attack has techniques, benign none
    if benign:
        assert truth["accounts"]
        assert truth["trap"]  # what makes it look like an attack: the point of the scenario
    assert all(TECHNIQUE.match(t) for t in truth["attack_techniques"])
    assert set(truth["hosts"]) <= {"srv-ssh-01", "srv-web-01"}
    for step in scenario["steps"]:
        assert step["host"] in truth["hosts"]
        assert ("log" in step) != ("file" in step)
        if "log" in step:
            assert step["log"] in {"auth", "nginx", "squid"}


@pytest.mark.parametrize("path", SCENARIOS, ids=lambda p: p.stem)
def test_scenario_only_uses_documentation_addresses(path: Path) -> None:
    text = path.read_text()
    for raw in IPV4.findall(text):
        ip = ipaddress.ip_address(raw)
        assert ip in LAB_NETWORK or any(ip in net for net in DOC_NETWORKS), raw
    truth = _load(path)["ground_truth"]
    for ip in truth.get("attacker_ips", []) + truth.get("actor_ips", []):
        assert any(ipaddress.ip_address(ip) in net for net in DOC_NETWORKS), ip
    for domain in _load(path)["ground_truth"].get("attacker_domains", []):
        assert domain.endswith(".example"), domain
        assert DOMAIN.search(text)


@pytest.mark.parametrize("path", SCENARIOS, ids=lambda p: p.stem)
def test_recordings_exist_and_match_the_scenario(path: Path) -> None:
    scenario = _load(path)
    folder = BENIGN_FIXTURES if path.stem.startswith("benign-") else FIXTURES
    alerts = _jsonl(folder / f"{path.stem}.alerts.jsonl")
    events = _jsonl(folder / f"{path.stem}.events.jsonl")
    assert alerts, "a scenario must raise at least one Wazuh alert"
    assert len(events) >= len(alerts) - 2  # FIM alerts are not always archived as events
    hosts = set(scenario["ground_truth"]["hosts"])
    for doc in alerts + events:
        assert doc["agent"]["name"] in hosts
        assert "full_log" in doc or "syscheck" in doc


def test_recordings_expose_what_rules_miss() -> None:
    """Beaconing raises no alert but every beacon is in the archived events."""
    alerts = _jsonl(FIXTURES / "c2-beaconing.alerts.jsonl")
    events = _jsonl(FIXTURES / "c2-beaconing.events.jsonl")
    beacon = [e for e in events if "telemetry.cdn-sync.example" in e.get("full_log", "")]
    assert len(beacon) == 20
    assert not any("telemetry.cdn-sync.example" in a.get("full_log", "") for a in alerts)


def test_custom_wazuh_rules_are_well_formed_and_tested() -> None:
    """local_rules.xml must be valid XML (no "--" inside comments...) and every custom rule must
    have at least one line in rules-tests.tsv (run on the VM by scripts/test-rules.sh)."""
    import xml.etree.ElementTree as ET

    wazuh = ROOT / "lab" / "wazuh"
    rules = (wazuh / "config" / "wazuh_cluster" / "local_rules.xml").read_text()
    tree = ET.fromstring(f"<root>{rules}</root>")
    ids = {rule.get("id") for rule in tree.iter("rule")}
    assert ids
    assert all(i is not None and 100000 <= int(i) <= 120000 for i in ids)
    lines = (wazuh / "rules-tests.tsv").read_text().splitlines()
    tested = {line.split("\t", 1)[0] for line in lines if line and not line.startswith("#")}
    assert ids <= tested
