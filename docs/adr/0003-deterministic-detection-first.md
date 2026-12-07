# ADR 0003 — Deterministic detection first, LLM second

* **Status:** Accepted — 2026-12-07
* **Context:** In the prototype, "the cascade" meant a small then a large LLM, but every event
  still went through an LLM, and when no LLM was available a keyword fallback pretended to be one
  (and could be steered by injected log lines). On CPU, an LLM call costs tens of seconds.

## Decision

A three-stage cascade, cheapest first:

1. **Rules** (Wazuh rules, our correlation rules, optional Sigma): turn raw events into alerts and
   group alerts into **incidents** by entity (IP, account, host) and time window. Deterministic,
   testable, explainable, milliseconds.
2. **LLM** (qwen2.5:7b): only for incidents — summarise, map to ATT&CK, rank hypotheses, draft a
   plan grounded in runbooks. Its output is validated and grounded (every evidence item must cite a
   real event id).
3. **Human**: anything uncertain, high-risk or contradictory escalates to an analyst (ADR 0004/0005).

Outputs always say which engine produced them (`engine: rules | llm`); a rule result is never
labelled as an AI analysis.

## Consequences

* ✅ Most events never reach the LLM → latency, cost and energy drop (measured in phase 7).
* ✅ The LLM sees curated, de-duplicated, guarded context — smaller prompts, fewer hallucinations.
* ⚠️ Rule quality bounds what the LLM ever sees; detection coverage is measured explicitly.
