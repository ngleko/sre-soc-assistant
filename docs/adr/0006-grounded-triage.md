# ADR 0006 — Grounded triage: narrow calls, closed choices, code-checked claims

* **Status:** Accepted — 2026-12-08
* **Context:** The LLM is a 7B model on CPU (qwen2.5:7b, ~30 prompt tokens/s). Asked directly,
  it names a wrong ATT&CK technique with confidence (a binary named like a kernel thread →
  "T1055"). It copies long ids badly, writes fluent text that may name an address that appears
  nowhere, and follows a long prompt less carefully than a short one. Its inputs include log
  lines partly written by attackers.

## Decision

1. **One narrow task per call**, each with a small JSON Schema: analysis (summary, hypotheses,
   behaviours) → ATT&CK mapping → response plan. The system prompt and the incident brief come
   first and are identical in every call, so Ollama reuses its cached prefix.
2. **Closed choices.** Log lines are cited by short aliases (`E1`…); the technique ids offered
   are those retrieved for this incident; the runbook sections are those retrieved for this
   plan. Each list becomes an `enum` in the schema, so constrained decoding cannot produce
   anything else. Code checks the same rules again.
3. **Retrieval with rewritten queries.** Raw log lines do not resemble ATT&CK descriptions; the
   model first describes each attacker action in ATT&CK style ("Adversaries may…"), and those
   sentences are the retrieval queries (hybrid BM25 + bge-m3, fused with Reciprocal Rank
   Fusion).
4. **Verification call.** Each technique the model adds is checked by a second, short call that
   sees only the technique's official description and the cited lines, and must quote the
   matching sentence word for word; code checks that the quote exists.
5. **Grounding in code.** Every IP, domain or file name, path and hash written by the model must
   occur in the incident's data (or, for a plan step, in the runbook section it cites). Items
   that fail are dropped and reported with the reason.
6. **Evaluation harness** against the replay scenarios' ground truth: technique recall (rules
   alone, then with the LLM), LLM precision, retrieval recall, grounding, cost.

## Consequences

* ✅ What reaches the analyst is checkable: every claim points to log lines and every step to a
  runbook section, with file and line numbers.
* ✅ The verification call turns "sounds related" answers into rejections, at the cost of one
  short call per proposed technique.
* ⚠️ Several calls per incident: minutes on CPU. Triage runs on incidents only (ADR 0003), never
  on raw events.
* ⚠️ Grounding checks values, not reasoning: a wrong explanation that uses real values passes.
  The evaluation measures that residual error; phase 4 adds guardrails and red teaming.
