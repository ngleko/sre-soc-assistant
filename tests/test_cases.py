"""Case memory: shipped cases, the append-only store, similarity, and use in triage."""

from __future__ import annotations

import ipaddress
import re
from datetime import UTC, datetime
from pathlib import Path

import pytest

from soc_assistant.attack import TechniqueStatus, catalogue
from soc_assistant.cases import CaseStore, case_id_for, open_case, similar_cases
from soc_assistant.config import Settings
from soc_assistant.triage import Triager
from soc_assistant.triage.schemas import Plan, Step, TechniqueCheck
from tests.test_triage import TRANSFER, honeytoken_incident, kb, lab, scripted

ROOT = Path(__file__).resolve().parent.parent
SHIPPED = ROOT / "knowledge" / "cases"


def store(tmp_path: Path) -> CaseStore:
    return CaseStore(SHIPPED, tmp_path / "cases.jsonl")


def incident_on(host: str, many_hosts: bool = False):  # type: ignore[no-untyped-def]
    return next(i for i in lab().incidents if host in i.hosts and (len(i.hosts) > 1) == many_hosts)


def test_shipped_cases_are_valid_fictional_and_closed(tmp_path: Path) -> None:
    cases = store(tmp_path).all()
    assert len({c.id for c in cases}) == len(cases) == 4
    attack = catalogue()
    for case in cases:
        assert case.origin == "knowledge"
        assert case.status == "closed"
        assert case.title.startswith("Fictional example")
        assert case.resolution
        assert case.root_cause
        for tid in case.techniques:
            assert attack.check(tid).status is TechniqueStatus.VALID, (case.id, tid)
        text = case.model_dump_json()
        for ip in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text):
            assert ipaddress.ip_address(ip) in ipaddress.ip_network("198.51.100.0/24") or (
                ipaddress.ip_address(ip) in ipaddress.ip_network("203.0.113.0/24")
            )
        assert all(d.endswith(".example") for d in re.findall(r"domain:([\w.-]+)", text))


def test_store_appends_and_last_version_wins(tmp_path: Path) -> None:
    cases = store(tmp_path)
    incident = honeytoken_incident()
    case = cases.save(open_case(incident, "first", "true_positive", ["T1190", "T1190"]))
    assert case.id == case_id_for(incident.id)
    assert case.techniques == ["T1190"]
    cases.save(case.model_copy(update={"summary": "second"}))
    closed = cases.close(
        case.id,
        root_cause=" path traversal ",
        resolution="blocked, patched",
        when=datetime(2026, 12, 8, tzinfo=UTC),
    )
    assert closed.status == "closed"
    assert closed.root_cause == "path traversal"
    again = cases.get(case.id)
    assert again is not None
    assert again.summary == "second"
    assert again.closed == datetime(2026, 12, 8, tzinfo=UTC)
    assert len((tmp_path / "cases.jsonl").read_text().splitlines()) == 3  # history kept
    with pytest.raises(KeyError):
        cases.close("CASE-nope", root_cause="x", resolution="y")
    with pytest.raises(ValueError, match="knowledge base"):
        cases.close("CASE-2026-0402", root_cause="x", resolution="y")


def test_similar_cases_explain_why(tmp_path: Path) -> None:
    cases = store(tmp_path).all()
    web = similar_cases(incident_on("srv-web-01"), cases)
    assert web[0].case.id == "CASE-2026-0520"
    assert "T1505.003" in web[0].reasons[0]
    takeover = [m.case.id for m in similar_cases(incident_on("srv-ssh-01"), cases)]
    assert takeover == ["CASE-2026-0311", "CASE-2026-0402"]
    honey = similar_cases(honeytoken_incident(), cases, k=5)
    assert [m.case.id for m in honey] == ["CASE-2026-0520"]  # shares T1190; others share nothing


def test_open_and_own_cases_are_never_offered(tmp_path: Path) -> None:
    cases = store(tmp_path)
    incident = honeytoken_incident()
    mine = open_case(incident, "s", "true_positive", incident.techniques)
    cases.save(mine)
    assert all(m.case.id != mine.id for m in similar_cases(incident, cases.all(), k=10))
    cases.close(mine.id, root_cause="r", resolution="x")
    assert all(m.case.id != mine.id for m in similar_cases(incident, cases.all(), k=10))


def test_plan_may_cite_a_past_case_but_not_copy_its_values(tmp_path: Path) -> None:
    llm = scripted(TechniqueCheck(matching_sentence=TRANSFER, shows_technique=True))
    llm.answers[Plan] = [
        Plan(
            steps=[
                Step(
                    phase="containment",
                    kind="block_ip",
                    target="ip:192.0.2.66",
                    action="Block 192.0.2.66 as was done for the upload-plugin web shell",
                    source="case:CASE-2026-0520",
                    evidence=["E3"],
                    risk="low",
                ),
                Step(
                    phase="containment",
                    kind="block_ip",
                    target="ip:203.0.113.200",
                    action="Block 203.0.113.200",  # the past case's address, not this incident's
                    source="case:CASE-2026-0520",
                    evidence=["E3"],
                    risk="low",
                ),
            ]
        )
    ]
    triager = Triager(llm, kb(), Settings(_env_file=None), store(tmp_path).all())
    triage = triager.triage(honeytoken_incident(), lab().events_by_id)
    assert [m.id for m in triage.similar_cases] == ["CASE-2026-0520"]
    plan_prompt = next(m for schema, m, _ in llm.calls if schema is Plan)[1].content
    assert "[case:CASE-2026-0520] Past case CASE-2026-0520" in plan_prompt
    assert [s.source_ref for s in triage.plan] == [
        "case CASE-2026-0520 (knowledge, closed 2026-05-22)"
    ]
    assert "203.0.113.200" in triage.grounding.dropped[-1].problem
