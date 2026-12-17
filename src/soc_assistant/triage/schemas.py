"""What each LLM call must return: one narrow task per call, small schemas.

The models are static (typed, testable). Per incident, ``constrained_schema`` adds ``enum``
lists to the JSON Schema sent to Ollama, so that constrained decoding can only produce aliases
of log lines that exist, technique ids that were offered, and runbook sections that were
retrieved. The grounding check verifies the same rules again in code.
"""

from __future__ import annotations

import copy
from collections.abc import Mapping, Sequence
from typing import Any, Literal

from pydantic import BaseModel, Field

Confidence = Literal["low", "medium", "high"]
Phase = Literal["triage", "containment", "eradication", "recovery"]
# The action catalogue (``triage/guardrails.py`` says what each kind may do and act on).
ActionKind = Literal[
    "collect_evidence",
    "investigate",
    "monitor",
    "notify",
    "block_ip",
    "block_domain",
    "disable_account",
    "isolate_host",
    "kill_process",
    "quarantine_file",
    "remove_persistence",
    "reset_credentials",
    "patch",
    "reimage_host",
    "restore_service",
]
NO_TARGET = "none"


class Hypothesis(BaseModel):
    statement: str = Field(description="One possible explanation: root cause or objective.")
    evidence: list[str] = Field(min_length=1, description="Aliases of supporting log lines.")
    confidence: Confidence


class Behaviour(BaseModel):
    description: str = Field(
        description="One attacker action in ATT&CK style: 'Adversaries may … (artefact)'."
    )
    evidence: list[str] = Field(min_length=1)


class Analysis(BaseModel):
    """Call 1: what happened."""

    summary: str = Field(description="3 to 5 sentences: what happened, in order, and impact.")
    classification: Literal["true_positive", "false_positive", "undetermined"]
    hypotheses: list[Hypothesis] = Field(min_length=1, max_length=3)
    behaviours: list[Behaviour] = Field(min_length=1, max_length=8)


class Claim(BaseModel):
    text: str = Field(description="One sentence of the answer.")
    evidence: list[str] = Field(
        default_factory=list,
        description="Aliases of the log lines (E1...) or lookups (L1...) that show it.",
    )


class ThreadAnswer(BaseModel):
    """An analyst's question in the war room, answered from the incident's data only."""

    answerable: bool = Field(description="False when the data given does not answer it.")
    claims: list[Claim] = Field(max_length=5)


class TechniqueChoice(BaseModel):
    technique_id: str
    evidence: list[str] = Field(min_length=1)
    rationale: str = Field(description="One sentence linking the log lines to the technique.")


class TechniqueMapping(BaseModel):
    """Call 2: which offered ATT&CK techniques the evidence supports (possibly none)."""

    techniques: list[TechniqueChoice] = Field(max_length=6)


class TechniqueCheck(BaseModel):
    """Call 2b: an independent check of one proposed technique against its cited lines only."""

    matching_sentence: str = Field(
        description="The sentence of the technique description that the log lines show, copied "
        "word for word; empty if none."
    )
    shows_technique: bool


class Step(BaseModel):
    phase: Phase
    kind: ActionKind = Field(description="The kind of action, from the catalogue.")
    target: str = Field(
        description="The entity of this incident the action acts on (kind:value), or none."
    )
    action: str = Field(description="Imperative, concrete: names the host/account/address.")
    source: str = Field(description="Id of the runbook section this step follows.")
    evidence: list[str] = Field(min_length=1)
    risk: Literal["low", "medium", "high"] = Field(
        description="Risk of the action itself for production (blocking, killing, deleting)."
    )


class Plan(BaseModel):
    """Call 3: a response plan, proposed to humans; nothing here is ever executed."""

    steps: list[Step] = Field(min_length=1, max_length=8)


def constrained_schema(
    model: type[BaseModel], enums: Mapping[str, Sequence[str]]
) -> dict[str, Any]:
    """``model``'s JSON Schema with ``enum`` set on every property named in ``enums``.

    A property holding a list gets the enum on its items. An empty value list is replaced by a
    placeholder that the grounding check rejects, since JSON Schema has no empty enum.
    """
    schema = copy.deepcopy(model.model_json_schema())

    def visit(node: Any) -> None:
        if isinstance(node, dict):
            for name, prop in (node.get("properties") or {}).items():
                if name in enums and isinstance(prop, dict):
                    values = list(enums[name]) or ["NONE"]
                    target = prop["items"] if prop.get("type") == "array" else prop
                    target.pop("type", None)
                    target["enum"] = values
            for value in node.values():
                visit(value)
        elif isinstance(node, list):
            for value in node:
                visit(value)

    visit(schema)
    return schema
