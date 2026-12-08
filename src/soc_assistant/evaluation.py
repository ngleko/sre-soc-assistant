"""Score triage against the lab's ground truth (each replay scenario ships its own).

Scenarios are matched to incidents by attacker addresses, never by name: an incident answers
for every scenario whose attacker IPs it holds. Metrics, per incident:

* ATT&CK recall of the rules alone, then of rules + LLM (the LLM's added value);
* LLM precision: techniques it added that the ground truth lists (others are false positives);
* retrieval recall: techniques the rules missed that were at least *offered* to the model;
* grounding: share of the model's items kept by the checks;
* classification, plan size, and cost (seconds, tokens).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict

from soc_assistant.correlation import Incident
from soc_assistant.ingest import EntityKind
from soc_assistant.triage import Triage


def load_ground_truth(directory: Path) -> dict[str, dict[str, Any]]:
    return {
        path.stem: json.loads(path.read_text(encoding="utf-8"))["ground_truth"]
        for path in sorted(directory.glob("*.json"))
    }


def scenarios_of(incident: Incident, truths: dict[str, dict[str, Any]]) -> list[str]:
    ips = set(incident.entities_of(EntityKind.IP))
    return [name for name, truth in truths.items() if ips & set(truth.get("attacker_ips", []))]


class IncidentScore(BaseModel):
    model_config = ConfigDict(frozen=True)

    incident_id: str
    scenarios: list[str]
    expected: list[str]
    rules: list[str]
    llm_correct: list[str]
    llm_wrong: list[str]
    missed: list[str]
    offered: list[str]  # missed by the rules, but retrieved as candidates
    classification: str
    expected_classification: str
    kept: int
    checked: int
    plan_steps: int
    seconds: float
    prompt_tokens: int
    completion_tokens: int

    @property
    def recall_rules(self) -> float:
        return _ratio(len(set(self.rules) & set(self.expected)), len(self.expected))

    @property
    def recall_triage(self) -> float:
        found = (set(self.rules) | set(self.llm_correct)) & set(self.expected)
        return _ratio(len(found), len(self.expected))


def score(incident: Incident, triage: Triage, truths: dict[str, dict[str, Any]]) -> IncidentScore:
    names = scenarios_of(incident, truths)
    expected = sorted({t for n in names for t in truths[n].get("attack_techniques", [])})
    rules = sorted(set(triage.techniques_rules))
    added = [t.id for t in triage.techniques_llm]
    missed_by_rules = [t for t in expected if t not in rules]
    classes = {truths[n].get("classification") for n in names}
    found = set(rules) | set(added)
    return IncidentScore(
        incident_id=incident.id,
        scenarios=names,
        expected=expected,
        rules=rules,
        llm_correct=[t for t in added if t in expected],
        llm_wrong=[t for t in added if t not in expected],
        missed=[t for t in expected if t not in found],
        offered=[t for t in missed_by_rules if t in triage.candidates],
        classification=triage.classification,
        expected_classification="true_positive" if "security" in classes else "undetermined",
        kept=triage.grounding.checked - len(triage.grounding.dropped),
        checked=triage.grounding.checked,
        plan_steps=len(triage.plan),
        seconds=triage.seconds,
        prompt_tokens=triage.usage.prompt_tokens,
        completion_tokens=triage.usage.completion_tokens,
    )


class EvalSummary(BaseModel):
    model_config = ConfigDict(frozen=True)

    incidents: int
    expected: int
    found_rules: int
    found_triage: int
    llm_correct: int
    llm_wrong: int
    classification_ok: int
    kept: int
    checked: int
    seconds: float

    @classmethod
    def of(cls, scores: list[IncidentScore]) -> EvalSummary:
        return cls(
            incidents=len(scores),
            expected=sum(len(s.expected) for s in scores),
            found_rules=sum(len(set(s.rules) & set(s.expected)) for s in scores),
            found_triage=sum(len(s.expected) - len(s.missed) for s in scores),
            llm_correct=sum(len(s.llm_correct) for s in scores),
            llm_wrong=sum(len(s.llm_wrong) for s in scores),
            classification_ok=sum(s.classification == s.expected_classification for s in scores),
            kept=sum(s.kept for s in scores),
            checked=sum(s.checked for s in scores),
            seconds=round(sum(s.seconds for s in scores), 1),
        )


def _ratio(part: int, whole: int) -> float:
    return round(part / whole, 3) if whole else 1.0
