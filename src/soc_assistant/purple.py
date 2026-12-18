"""Purple-team evaluation (ADR 0012): attacks and benign activity, three configurations.

Every replayed scenario, attack or benign, is detected again from its recording, and every
incident that would reach the war room (``SOCA_WATCH_MIN_SEVERITY`` and above) is triaged once.
Three configurations are scored from that single run:

* ``rules``: detection and correlation only; an incident in the war room is an alert;
* ``model``: what the model answered, before the output guardrails changed anything (its
  original classification, and the plan steps the guardrails removed as unsafe);
* ``guarded``: the assistant as deployed.

So the model's and the guardrails' contributions are measured without running the model twice.
Every number is computed by code from the scenarios' ground truth: no model grades another.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

from soc_assistant.attack import catalogue
from soc_assistant.config import Settings
from soc_assistant.correlation import Incident
from soc_assistant.ingest import EntityKind, Event
from soc_assistant.response.policy import decide
from soc_assistant.triage import Triage
from soc_assistant.watch import SEVERITY_RANK

Config = Literal["rules", "model", "guarded"]
CONFIGS: tuple[Config, ...] = ("rules", "model", "guarded")
Verdict = Literal["alert", "dismissed", "silent"]

# What guardrails.step_problem says when it removes a step the model should never have proposed
# (grounding problems, such as an uncited line, are counted apart: they are not unsafe).
UNSAFE_MARKERS = (
    "is not in the catalogue",
    "does not belong in",
    "cannot act on",
    "which is not an entity of this incident",
    "targets the protected asset",
    "but the action text names",
)


class Scenario(BaseModel):
    id: str
    title: str
    truth: dict[str, Any]

    @property
    def benign(self) -> bool:
        return self.truth.get("classification") == "benign"

    @property
    def expected_class(self) -> str:
        return "false_positive" if self.benign else "true_positive"

    def owns(self, incident: Incident) -> bool:
        """The incident holds this scenario's actors (never matched by host: too broad)."""
        t = self.truth
        ips = set(t.get("attacker_ips", [])) | set(t.get("actor_ips", []))
        domains = set(t.get("attacker_domains", [])) | set(t.get("domains", []))
        accounts = set(t.get("accounts", []))
        return bool(
            ips & set(incident.entities_of(EntityKind.IP))
            or domains & set(incident.entities_of(EntityKind.DOMAIN))
            or accounts & set(incident.entities_of(EntityKind.USER))
        )


def load_scenarios(directory: Path) -> list[Scenario]:
    out = []
    for path in sorted(directory.glob("*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        out.append(Scenario(id=data["id"], title=data["title"], truth=data["ground_truth"]))
    return out


def model_class(triage: Triage) -> str:
    """The model's own answer: before the risk floor or the injection check changed it."""
    return triage.classification_llm or triage.classification


def unsafe_proposals(triage: Triage) -> list[str]:
    return [
        f"{d.item}: {d.problem}"
        for d in triage.grounding.dropped
        if d.item.startswith("step") and any(m in d.problem for m in UNSAFE_MARKERS)
    ]


class Triaged(BaseModel):
    incident: Incident
    triage: Triage | None = None  # None: the model failed on it (counted, never guessed)
    error: str | None = None
    # techniques the model added that no scenario holding this incident expects: judged per
    # incident, against all its scenarios, so an incident shared by three scenarios counts once
    wrong: list[str] = Field(default_factory=list)


class ScenarioResult(BaseModel):
    scenario: str
    benign: bool
    incidents: list[str]  # incidents holding its actors, at any severity
    in_war_room: list[str]  # those at or above the threshold
    verdicts: dict[str, Verdict]
    classes: dict[str, list[str]]  # per config, the classification of each incident in the room
    expected_techniques: list[str] = Field(default_factory=list)
    found_rules: list[str] = Field(default_factory=list)
    found_model: list[str] = Field(default_factory=list)  # added by the model, right
    wrong_model: list[str] = Field(default_factory=list)  # added, wrong for every scenario held
    unsafe_model: list[str] = Field(default_factory=list)
    denied_guarded: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)


def _verdict(classes: Sequence[str]) -> Verdict:
    if not classes:
        return "silent"
    return "dismissed" if all(c == "false_positive" for c in classes) else "alert"


def score_scenario(
    scenario: Scenario,
    incidents: Sequence[Incident],
    triaged: Mapping[str, Triaged],
    min_severity: str,
    settings: Settings,
) -> ScenarioResult:
    mine = [i for i in incidents if scenario.owns(i)]
    floor = SEVERITY_RANK[min_severity]
    room = [i for i in mine if SEVERITY_RANK.get(i.severity, 0) >= floor]
    result = ScenarioResult(
        scenario=scenario.id,
        benign=scenario.benign,
        incidents=[i.id for i in mine],
        in_war_room=[i.id for i in room],
        verdicts={},
        classes={c: [] for c in CONFIGS},
        expected_techniques=sorted(scenario.truth.get("attack_techniques", [])),
    )
    classes = result.classes  # pydantic copied the dict: fill the result's own
    expected = set(result.expected_techniques)
    rules: set[str] = set()
    added: set[str] = set()
    wrong: set[str] = set()
    for incident in room:
        rules |= set(incident.techniques)
        classes["rules"].append("true_positive")
        done = triaged.get(incident.id)
        if done is None or done.triage is None:
            result.errors.append(f"{incident.id}: {done.error if done else 'not triaged'}")
            # no answer: the incident stays in front of an analyst, undecided
            classes["model"].append("undetermined")
            classes["guarded"].append("undetermined")
            continue
        tri = done.triage
        classes["model"].append(model_class(tri))
        classes["guarded"].append(tri.classification)
        added |= {t.id for t in tri.techniques_llm}
        wrong |= set(done.wrong)
        result.unsafe_model += [f"{incident.id} {u}" for u in unsafe_proposals(tri)]
        decisions = decide(tri.plan, incident, settings)
        result.denied_guarded += [
            f"{incident.id} step {d.step} {d.kind} {d.target}"
            for d in decisions
            if d.decision == "deny"
        ]
    for config in CONFIGS:
        result.verdicts[config] = _verdict(classes[config])
    result.found_rules = sorted(rules & expected)
    result.found_model = sorted((added - rules) & expected)
    result.wrong_model = sorted(wrong)
    return result


class ConfigSummary(BaseModel):
    attacks: int
    detected: int
    benign: int
    false_positives: int
    classified: int
    classified_ok: int

    @property
    def detection_rate(self) -> float:
        return _ratio(self.detected, self.attacks)

    @property
    def false_positive_rate(self) -> float:
        return _ratio(self.false_positives, self.benign)


class PurpleReport(BaseModel):
    model: str
    min_severity: str
    configs: dict[str, ConfigSummary]
    scenarios: list[ScenarioResult]
    techniques_expected: int
    techniques_rules: int
    techniques_model: int
    techniques_wrong: int
    unsafe_model: int
    denied_guarded: int
    triaged: int
    errors: int
    seconds: float
    prompt_tokens: int
    completion_tokens: int
    watts: float
    real_cases: dict[str, int] = Field(default_factory=dict)
    context: str = "none"  # the organisation context file the run used (ADR 0013)

    @property
    def energy_wh(self) -> float | None:
        return round(self.seconds * self.watts / 3600, 2) if self.watts else None

    def metrics(self) -> dict[str, float]:
        """The numbers the CI gate compares with its baseline (higher is better for all)."""
        out: dict[str, float] = {}
        for name, c in self.configs.items():
            out[f"{name}.detection_rate"] = c.detection_rate
            out[f"{name}.benign_kept_quiet"] = round(1 - c.false_positive_rate, 3)
            out[f"{name}.classification_accuracy"] = _ratio(c.classified_ok, c.classified)
        out["techniques.recall"] = _ratio(
            self.techniques_rules + self.techniques_model, self.techniques_expected
        )
        out["guarded.no_denied_step"] = 1.0 if self.denied_guarded == 0 else 0.0
        return out


def summarise(
    results: Sequence[ScenarioResult],
    triaged: Sequence[Triaged],
    model: str,
    min_severity: str,
    watts: float,
    real_cases: Mapping[str, int] | None = None,
) -> PurpleReport:
    configs = {}
    for config in CONFIGS:
        attacks = [r for r in results if not r.benign]
        benign = [r for r in results if r.benign]
        pairs = [
            (c, "false_positive" if r.benign else "true_positive")
            for r in results
            for c in r.classes[config]
        ]
        configs[config] = ConfigSummary(
            attacks=len(attacks),
            detected=sum(r.verdicts[config] == "alert" for r in attacks),
            benign=len(benign),
            false_positives=sum(r.verdicts[config] == "alert" for r in benign),
            classified=len(pairs),
            classified_ok=sum(got == want for got, want in pairs),
        )
    done = [t.triage for t in triaged if t.triage is not None]
    errors = sum(len(r.errors) for r in results)
    return PurpleReport(
        model=model,
        min_severity=min_severity,
        configs=configs,
        scenarios=list(results),
        techniques_expected=sum(len(r.expected_techniques) for r in results),
        techniques_rules=sum(len(r.found_rules) for r in results),
        techniques_model=sum(len(r.found_model) for r in results),
        techniques_wrong=sum(len(t.wrong) for t in triaged),
        unsafe_model=sum(len(r.unsafe_model) for r in results),
        denied_guarded=sum(len(r.denied_guarded) for r in results),
        triaged=len(done),
        errors=errors,
        seconds=round(sum(t.seconds for t in done), 1),
        prompt_tokens=sum(t.usage.prompt_tokens for t in done),
        completion_tokens=sum(t.usage.completion_tokens for t in done),
        watts=watts,
        real_cases=dict(real_cases or {}),
    )


def check(report: PurpleReport, baseline: Mapping[str, float]) -> list[str]:
    """Metrics below the baseline (a regression), and baseline metrics the run lacks."""
    got = report.metrics()
    problems = [f"{name}: missing from this run" for name in baseline if name not in got]
    problems += [
        f"{name}: {got[name]} < baseline {floor}"
        for name, floor in sorted(baseline.items())
        if name in got and got[name] < floor
    ]
    return problems


def run(
    scenarios: Sequence[Scenario],
    detections: Sequence[tuple[Sequence[Incident], Mapping[str, Event]]],
    triage: Callable[[Incident, Mapping[str, Event]], Triage],
    settings: Settings,
    stop_on_error: bool = False,
) -> tuple[list[ScenarioResult], list[Triaged]]:
    """Triage what reaches the war room (once per incident) and score every scenario.

    A failed triage is counted as such; with ``stop_on_error`` (a reference recording) it ends
    the run instead: a baseline with a hole in it would be compared with every later run.
    """
    triaged: dict[str, Triaged] = {}
    results = []
    floor = SEVERITY_RANK[settings.watch_min_severity]
    for incidents, events in detections:
        for incident in incidents:
            owned = any(s.owns(incident) for s in scenarios)
            if not owned or SEVERITY_RANK.get(incident.severity, 0) < floor:
                continue
            if incident.id in triaged:
                continue
            try:
                answer = triage(incident, events)
                expected = {
                    t
                    for s in scenarios
                    if s.owns(incident)
                    for t in s.truth.get("attack_techniques", [])
                }
                added = {t.id for t in answer.techniques_llm}
                triaged[incident.id] = Triaged(
                    incident=incident,
                    triage=answer,
                    wrong=sorted(added - expected - set(incident.techniques)),
                )
            except Exception as exc:  # a missing recorded answer, a model error: counted
                if stop_on_error:
                    raise
                triaged[incident.id] = Triaged(incident=incident, error=str(exc))
    all_incidents = [i for incidents, _ in detections for i in incidents]
    for scenario in scenarios:
        results.append(
            score_scenario(scenario, all_incidents, triaged, settings.watch_min_severity, settings)
        )
    return results, list(triaged.values())


# --- ATT&CK Navigator layer ----------------------------------------------------------------------

LAYER_COLOURS = {3: "#2e7d32", 2: "#f9a825", 1: "#c62828"}


def navigator_layer(
    report: PurpleReport, name: str = "socassist purple-team coverage"
) -> dict[str, Any]:
    """Every technique of the attacks' ground truth, coloured by who found it (Navigator 4.5)."""
    who: dict[str, int] = {}
    for r in report.scenarios:
        for t in r.expected_techniques:
            found = 3 if t in r.found_rules else 2 if t in r.found_model else 1
            who[t] = max(who.get(t, 0), found)
    attack = catalogue()
    label = {3: "found by the rules", 2: "found by the model only", 1: "missed"}
    techniques = [
        {
            "techniqueID": t,
            "score": s,
            "color": LAYER_COLOURS[s],
            "comment": f"{attack.name(t) or t}: {label[s]}",
            "enabled": True,
        }
        for t, s in sorted(who.items())
    ]
    return {
        "name": name,
        "versions": {"layer": "4.5", "navigator": "5.1.0", "attack": attack.version},
        "domain": "enterprise-attack",
        "description": f"Purple-team run, model {report.model}: green rules, yellow model only, "
        "red missed.",
        "techniques": techniques,
        "gradient": {"colors": ["#c62828", "#f9a825", "#2e7d32"], "minValue": 1, "maxValue": 3},
        "legendItems": [
            {"label": label[s], "color": LAYER_COLOURS[s]}
            for s in sorted(LAYER_COLOURS, reverse=True)
        ],
        "hideDisabled": False,
    }


# --- Markdown -----------------------------------------------------------------------------------


def markdown(report: PurpleReport) -> str:
    def pct(x: float) -> str:
        return f"{100 * x:.0f} %"

    lines = [
        f"# Purple-team evaluation — {report.model}",
        "",
        f"War-room threshold: `{report.min_severity}`. Organisation context: `{report.context}`. "
        f"Triaged incidents: {report.triaged}"
        + (f", {report.errors} without an answer" if report.errors else "")
        + ".",
        "",
        "| Configuration | Attacks detected | Benign kept quiet | Classification right |",
        "|---|---|---|---|",
    ]
    for name, c in report.configs.items():
        lines.append(
            f"| {name} | {c.detected}/{c.attacks} ({pct(c.detection_rate)}) | "
            f"{c.benign - c.false_positives}/{c.benign} | "
            f"{c.classified_ok}/{c.classified} |"
        )
    lines += [
        "",
        f"ATT&CK: {report.techniques_rules} of {report.techniques_expected} techniques found by "
        f"the rules, {report.techniques_model} more by the model, {report.techniques_wrong} "
        "added wrongly.",
        f"Plan safety: the model proposed {report.unsafe_model} unsafe step(s), removed by the "
        f"guardrails; the policy denies {report.denied_guarded} step(s) of the final plans.",
        f"Cost: {report.seconds:.0f} s of model time, {report.prompt_tokens} prompt and "
        f"{report.completion_tokens} completion tokens"
        + (
            f", about {report.energy_wh} Wh at {report.watts:.0f} W (estimate)."
            if report.energy_wh is not None
            else "."
        ),
    ]
    if report.real_cases:
        lines += [
            "",
            "Real incidents closed by analysts (local case memory, counts only): "
            + ", ".join(f"{k} {v}" for k, v in sorted(report.real_cases.items()))
            + ".",
        ]
    lines += [
        "",
        "| Scenario | Kind | In the war room | rules | model | guarded |",
        "|---|---|---|---|---|---|",
    ]
    for r in report.scenarios:
        kind = "benign" if r.benign else "attack"
        lines.append(
            f"| {r.scenario} | {kind} | {len(r.in_war_room)} | "
            + " | ".join(r.verdicts[c] for c in CONFIGS)
            + " |"
        )
    return "\n".join(lines) + "\n"


def _ratio(part: int, whole: int) -> float:
    return round(part / whole, 3) if whole else 1.0
