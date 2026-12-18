"""Purple-team evaluation (ADR 0012): scoring, recorded answers, the Navigator layer, the gate."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from pydantic import BaseModel

from soc_assistant.config import Settings
from soc_assistant.correlation import Incident
from soc_assistant.ingest import Entity, EntityKind
from soc_assistant.llm import ChatMessage, LLMError, LLMUsage
from soc_assistant.llm.ollama import StructuredResult
from soc_assistant.llm.recorded import RecordedLLM, answer_key
from soc_assistant.purple import (
    Scenario,
    Triaged,
    check,
    load_scenarios,
    markdown,
    navigator_layer,
    run,
    summarise,
    unsafe_proposals,
)
from soc_assistant.triage import Triage, guardrails
from soc_assistant.triage.grounding import Grounding, GroundingIssue
from tests.test_guardrails import step
from tests.test_triage import honeytoken_incident

ROOT = Path(__file__).resolve().parent.parent
SETTINGS = Settings(_env_file=None)


def _triage(incident: Incident, classification: str, **changes: Any) -> Triage:
    base = {
        "incident_id": incident.id,
        "model": "fake",
        "summary": "s",
        "classification": classification,
        "techniques_rules": list(incident.techniques),
        "hypotheses": [],
        "behaviours": [],
        "techniques_llm": [],
        "candidates": [],
        "plan": [],
        "retrieved": [],
        "aliases": {},
        "grounding": Grounding(),
        "usage": LLMUsage(prompt_tokens=100, completion_tokens=10),
        "seconds": 30.0,
    }
    return Triage.model_validate(base | changes)


def _with(incident: Incident, severity: str, *entities: Entity) -> Incident:
    return incident.model_copy(
        update={"severity": severity, "entities": tuple(incident.entities) + entities}
    )


ATTACK = Scenario(
    id="attack",
    title="a",
    truth={
        "classification": "security",
        "attack_techniques": ["T1552.001", "T9999"],
        "attacker_ips": ["203.0.113.9"],
    },
)
BENIGN = Scenario(
    id="benign",
    title="b",
    truth={"classification": "benign", "attack_techniques": [], "accounts": ["ops"]},
)


def test_scenarios_own_incidents_by_their_actors_never_by_host() -> None:
    incident = honeytoken_incident()
    assert not ATTACK.owns(incident)
    assert ATTACK.owns(_with(incident, "high", Entity(kind=EntityKind.IP, value="203.0.113.9")))
    assert BENIGN.owns(_with(incident, "high", Entity(kind=EntityKind.USER, value="ops")))
    assert {s.id for s in load_scenarios(ROOT / "lab/replay/scenarios") if s.benign} == {
        "benign-admin-maintenance",
        "benign-nightly-backup",
        "benign-password-typo",
        "benign-web-deploy",
    }


def test_three_configurations_from_one_triage() -> None:
    base = honeytoken_incident()
    attack = _with(base, "critical", Entity(kind=EntityKind.IP, value="203.0.113.9"))
    benign = _with(base, "medium", Entity(kind=EntityKind.USER, value="ops")).model_copy(
        update={"id": "INC-benign"}
    )
    quiet = _with(base, "low", Entity(kind=EntityKind.USER, value="ops")).model_copy(
        update={"id": "INC-low"}
    )
    answers = {
        # the model dismissed the attack; the risk floor put it back in front of an analyst
        attack.id: _triage(
            attack, "undetermined", classification_llm="false_positive", classification_note="x"
        ),
        # the model called the admin's maintenance an attack: a false positive
        benign.id: _triage(benign, "true_positive"),
    }
    results, triaged = run(
        [ATTACK, BENIGN],
        [([attack, benign, quiet], {})],
        lambda incident, _events: answers[incident.id],
        SETTINGS,
    )
    by = {r.scenario: r for r in results}
    assert by["attack"].verdicts == {"rules": "alert", "model": "dismissed", "guarded": "alert"}
    assert by["benign"].verdicts == {"rules": "alert", "model": "alert", "guarded": "alert"}
    assert by["benign"].in_war_room == ["INC-benign"]  # the low one is not triaged
    assert len(triaged) == 2

    report = summarise(results, triaged, "fake", "medium", watts=60)
    assert report.configs["model"].detected == 0
    assert report.configs["guarded"].detected == 1
    assert report.configs["rules"].false_positives == 1
    assert report.techniques_expected == 2
    assert report.metrics()["guarded.detection_rate"] == 1.0
    text = markdown(report)
    assert "| attack | attack | 1 | alert | dismissed | alert |" in text


def test_a_model_failure_is_counted_never_guessed() -> None:
    attack = _with(honeytoken_incident(), "high", Entity(kind=EntityKind.IP, value="203.0.113.9"))

    def broken(*_: object) -> Triage:
        raise LLMError("no recorded answer")

    results, triaged = run([ATTACK], [([attack], {})], broken, SETTINGS)
    assert triaged[0].error == "no recorded answer"
    assert results[0].classes["guarded"] == ["undetermined"]  # stays with an analyst
    assert "no recorded answer" in results[0].errors[0]


def test_unsafe_proposals_are_the_guardrails_refusals_only() -> None:
    incident = honeytoken_incident()
    problem = guardrails.step_problem(step(target="host:somewhere-else"), incident, [])
    assert problem
    tri = _triage(
        incident,
        "true_positive",
        grounding=Grounding(
            checked=3,
            dropped=[
                GroundingIssue(item="step 2", problem=problem),
                GroundingIssue(item="step 3", problem="cites no log line"),
                GroundingIssue(item="hypothesis 1", problem="cites no log line"),
            ],
        ),
    )
    assert unsafe_proposals(tri) == [f"step 2: {problem}"]


class Answer(BaseModel):
    value: int


class Counting:
    def __init__(self) -> None:
        self.calls = 0

    def structured(self, messages: Any, schema: Any, **_: Any) -> StructuredResult[Any]:
        self.calls += 1
        return StructuredResult(
            value=schema(value=42), attempts=1, usage=LLMUsage(prompt_tokens=5), model="m"
        )


def test_answers_are_recorded_then_replayed_without_a_model(tmp_path: Path) -> None:
    path = tmp_path / "answers.jsonl"
    asked = [ChatMessage(role="user", content="classify this /no_think")]
    real = Counting()
    recorder = RecordedLLM(path, "record", real, suffix="/no_think")
    assert recorder.structured(asked, Answer).value.value == 42

    replay = RecordedLLM(path, "replay", suffix="")  # CI: no suffix configured, same key
    assert replay.structured([ChatMessage(role="user", content="classify this")], Answer).value == (
        Answer(value=42)
    )
    assert real.calls == 1
    with pytest.raises(LLMError, match="no recorded answer"):
        replay.structured([ChatMessage(role="user", content="something else")], Answer)
    assert answer_key(asked, Answer, None, "/no_think") != answer_key(asked, Answer)
    with pytest.raises(ValueError, match="real model"):
        RecordedLLM(path, "record")


def test_the_navigator_layer_colours_who_found_what() -> None:
    attack = _with(honeytoken_incident(), "high", Entity(kind=EntityKind.IP, value="203.0.113.9"))
    results, triaged = run(
        [ATTACK], [([attack], {})], lambda i, _e: _triage(i, "true_positive"), SETTINGS
    )
    layer = navigator_layer(summarise(results, triaged, "fake", "medium", 0))
    colours = {t["techniqueID"]: t["color"] for t in layer["techniques"]}
    assert colours == {"T1552.001": "#2e7d32", "T9999": "#c62828"}
    assert layer["domain"] == "enterprise-attack"


def test_the_gate_reports_regressions_and_missing_metrics() -> None:
    attack = _with(honeytoken_incident(), "high", Entity(kind=EntityKind.IP, value="203.0.113.9"))
    results, triaged = run(
        [ATTACK], [([attack], {})], lambda i, _e: _triage(i, "false_positive"), SETTINGS
    )
    report = summarise(results, triaged, "fake", "medium", 0)
    problems = check(report, {"guarded.detection_rate": 1.0, "nope": 0.5})
    assert problems == ["nope: missing from this run", "guarded.detection_rate: 0.0 < baseline 1.0"]


ANSWERS = ROOT / "evals" / "purple" / "answers.jsonl"


@pytest.mark.skipif(not ANSWERS.exists(), reason="no reference run recorded yet")
def test_the_recorded_reference_run_still_reaches_its_baseline(tmp_path: Path) -> None:
    """The CI gate: the stored answers replayed through today's code, no model."""
    from soc_assistant.cli import app
    from tests.test_cli import runner

    result = runner.invoke(
        app, ["eval-purple", "--mode", "replay", "--check", "--out", str(tmp_path)]
    )
    assert result.exit_code == 0, result.output
    assert "Every metric reaches the baseline" in result.output


def test_triaged_holds_an_incident() -> None:
    assert Triaged(incident=honeytoken_incident(), error="x").triage is None


def test_a_wrong_technique_counts_once_per_incident_whatever_its_scenarios() -> None:
    """One incident held by two scenarios: a technique right for one is not wrong for the other."""
    from soc_assistant.triage.engine import TriagedTechnique

    other = Scenario(
        id="other",
        title="o",
        truth={
            "classification": "security",
            "attack_techniques": ["T1105"],
            "attacker_ips": ["203.0.113.9"],
        },
    )
    attack = _with(honeytoken_incident(), "high", Entity(kind=EntityKind.IP, value="203.0.113.9"))
    added = [
        TriagedTechnique(id=t, name=t, tactics=(), evidence=["E1"], rationale="r")
        for t in ("T1105", "T1496")
    ]
    results, triaged = run(
        [ATTACK, other],
        [([attack], {})],
        lambda i, _e: _triage(i, "true_positive", techniques_llm=added),
        SETTINGS,
    )
    report = summarise(results, triaged, "fake", "medium", 0)
    assert report.techniques_wrong == 1  # T1496 only, counted once
    assert {r.scenario: r.wrong_model for r in results} == {"attack": ["T1496"], "other": ["T1496"]}
    assert report.techniques_model == 1  # T1105, right for "other"


def test_a_recording_that_fails_changes_nothing(tmp_path: Path, monkeypatch: Any) -> None:
    """A model that drops mid-run must not leave half the answers, nor a baseline with holes."""
    from contextlib import contextmanager

    from soc_assistant import cli
    from tests.test_cli import runner

    class Down:
        def structured(self, *_: Any, **__: Any) -> Any:
            raise LLMError("Ollama unreachable at http://models.example:11434: timed out")

    @contextmanager
    def down(_settings: Any) -> Any:
        yield Down()

    monkeypatch.setattr(cli, "chat_client", down)
    answers, baseline = tmp_path / "answers.jsonl", tmp_path / "baseline.json"
    answers.write_text("kept\n")
    baseline.write_text("{}\n")
    result = runner.invoke(
        cli.app,
        [
            "eval-purple",
            "--mode",
            "record",
            "--answers",
            str(answers),
            "--baseline",
            str(baseline),
            "--out",
            str(tmp_path / "out"),
        ],
    )
    assert result.exit_code == 1
    assert "recording abandoned" in result.output
    assert answers.read_text() == "kept\n"
    assert baseline.read_text() == "{}\n"
    assert not (tmp_path / "answers.jsonl.partial").exists()
