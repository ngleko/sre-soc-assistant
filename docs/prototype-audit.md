# Audit of the hackathon prototype

*Audit of the 2.5-day OVHcloud cybersecurity hackathon prototype (June 2026, team of three),
written on 2026-12-07 before restarting the project. It explains why this repository is a rewrite
rather than a continuation.*

## Summary

The prototype had a sound backbone: explicit input/output contracts, a clear separation between
trusted knowledge (runbooks) and untrusted telemetry (logs), the "preserve before eradicate"
rule, and a data-source seam meant to swap files for a real backend. In practice, however,
**no AI ran**: every output came from hard-coded keyword rules, retrieval never executed, the
injection guard was trivially bypassed, and "human in the loop" was a boolean nobody enforced.

## Findings verified by running the code

| Test | Observed | Why it matters |
|---|---|---|
| Run the prompt-injection scenario | Retrieval failed (missing dependency) → hard-coded runbook map; no model → keyword rules. Output: *"exfiltration or C2 detected"*, confidence 0.93 | **The injected line steered the verdict**: the rules read raw logs and matched the word *exfiltrate* inside the attacker's injected text. The demo meant to show injection resistance showed the opposite. |
| Same output, `energy_note` | `"model_used": "gpt-oss-20b"` | False — no model was called. The sustainability metric was misleading. |
| 5 crafted lines through the guard | 4/4 injections passed (different casing and spacing, French, polite paraphrase); 1 genuine piece of evidence (`attacker ran: rm -rf /var/log/*`) was **deleted** | False negatives (security) and false positives that **destroy evidence** (forensics). |
| C2 scenario IoCs | `agent.py` reported as a domain | Naive regex extraction. |

## Findings by area

**Reasoning**
- Keyword fallback presented as an analysis; reads unsanitised logs.
- The output contract was never given to the model; no constrained decoding.
- Announced small → large model cascade not implemented (thresholds unused).
- No grounding: evidence and IoCs produced by the model were never checked against the data.

**LLM security**
- Guard = 10 regular expressions; only the log `message` field was screened — titles, labels
  (e.g. user agents), change descriptions went to the prompt unscreened.
- Flagged lines were replaced, losing evidence (an injection attempt is itself an indicator).
- No output guardrail (any command could be proposed), no PII/secret handling, no knowledge-base
  integrity.

**Human in the loop / agentic pipeline**
- Approval was a boolean partly chosen by the model and enforced only by phase, not risk.
- Nothing paused for a human, nothing executed, nothing was audited; the dashboard file was empty.
- An experimental branch executed `iptables`, `kill -9` and `passwd -l` directly from model output.
- The team's incident-handling flowchart (crisis cell, evidence preservation, authority
  notification, report) was not implemented.

**Data & retrieval**
- Three hand-written fixtures of 4–5 log lines, non-ISO timestamps.
- "Correlation" counted alerts; no entity grouping or time windows.
- One embedding per whole runbook, invented section anchors, inconsistent embedding settings.

**Engineering**
- No tests, no CI, incomplete dependency list, broken virtual environment, README out of sync
  with the code.

## What carried over

The contract-first design, the trusted/untrusted channel model, the safety rules (now enforced in
code), the runbooks, the injection-in-logs scenario (now a red-team corpus), and the
incident-handling flowchart, which became the agent's state machine.
See the [ADRs](adr/README.md) and the [roadmap](roadmap.md).
