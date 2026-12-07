# ADR 0004 — The LLM proposes, a policy engine and a human dispose

* **Status:** Accepted — 2026-12-07
* **Context:** The assistant reads attacker-controlled data (logs, HTTP paths, user agents,
  file names). Prompt-injection defences reduce risk but never eliminate it. In the prototype,
  `requires_approval` was a boolean partly chosen by the model and nothing enforced it; an
  experimental branch executed `iptables`/`kill`/`passwd` straight from model output.

## Decision

* The LLM can only **propose** actions picked from a **closed catalogue** (`block_ip`,
  `disable_account`, `isolate_host`, `snapshot_host`, `kill_process`, …) with typed, validated
  targets. Free-text commands are never executed.
* A deterministic **policy engine** (code, not prompt) decides for each proposed action:
  `auto` (read-only / evidence preservation) · `approval` (one analyst) · `two_person`
  (crisis-level or irreversible) · `deny` (out of scope target, crown-jewel asset, wrong order —
  e.g. eradicate before preserve).
* Approvals happen through a human-in-the-loop checkpoint (LangGraph `interrupt`) with
  **approve / reject / modify / investigate**; **timeouts and errors default to reject**.
* Execution goes through Wazuh Active Response or lab adapters, **dry-run first**, and only
  inside the lab.
* Every decision is appended to a **hash-chained audit log** (who, what, why, model + prompt
  version).

## Consequences

* ✅ A successful prompt injection can at worst produce a bad *proposal* that a human sees.
* ✅ Auditable and replayable; the audit log doubles as forensic evidence.
* ⚠️ Slower than full automation by design; the policy matrix must be tuned to avoid
  approval fatigue (read-only work stays automatic).
