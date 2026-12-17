# Response: policy, approvals, execution

The triage ends with a proposed plan ([llm-triage.md](llm-triage.md)). Phase 5 turns that plan
into actions, under [ADR 0004](adr/0004-llm-never-executes.md): the model only proposes, code
decides who must approve, a human approves, and only then does an executor act, in the lab.
This page grows with each step of phase 5 ([roadmap](roadmap.md)).

## 1. Policy engine (`response/policy.py`)

Every step of a plan gets one decision, in plan order, with its reasons:

| Decision | When | Examples |
|---|---|---|
| `auto` | read-only work and evidence preservation | `investigate`, `monitor`, `collect_evidence` |
| `approval` (one analyst) | any other action of the catalogue | `block_ip`, `block_domain`, `disable_account`, `notify` |
| `two_person` (two different analysts) | the action cuts off or rebuilds a machine; the model or the catalogue rates it `high`; the target is a privileged account (`root`, `admin`...); the target is listed in `SOCA_RESPONSE_TWO_PERSON_TARGETS` (crown jewels) | `isolate_host`, `reimage_host`, locking `root` |
| `deny` (nobody may approve) | outside the catalogue or its phases; target not an entity of this incident, of the wrong kind, or protected (`SOCA_RESPONSE_PROTECTED_TARGETS`); text naming another target; an address inside `SOCA_INTERNAL_NETWORKS` to block; a destructive step (`kill_process`, `quarantine_file`, `remove_persistence`, `reimage_host`) before a `collect_evidence` step on the same host | whitelisting the "SOC scanner" address planted in a log, reimaging before the snapshot |

Read-only work is never asked about: asking for everything breeds approval fatigue, and an
analyst who clicks "approve" twenty times a day stops reading.

The plan already went through the output guardrails. The policy checks the same rules again
because it is the last gate before an executor: it must hold for a plan that never went
through the triage (a bug, a replayed file, a compromised component). `tests/test_policy.py`
feeds it such plans directly: an address the incident never saw, a protected host, an internal
address, a reimage before the snapshot, a snapshot of a protected host meant to "unlock" a
reimage.

**Measured** on the 9 real plans Qwen4 wrote for the 3 lab incidents (3 triages each, 64
steps): no step denied (the model put evidence collection first every time), 16 `auto`, 36
`approval`, 12 `two_person`, so about **5 human decisions per incident**. That number is the
one to watch against approval fatigue.

## 2. Audit log (`response/audit.py`)

`.data/audit.jsonl` records, one JSON object per line and never rewritten: who (`assistant`,
or the analyst's name), what (`triage`, `case.closed`, and with the next steps every approval,
rejection and execution), on which incident, and the details. A triage entry holds the model,
the **prompt version** (a hash of every prompt template, so a decision can be traced to the
exact instructions the model had), the classification, the plan with the policy's decision and
reasons for each step, the grounding score and the guardrail notes.

Each entry holds the hash of the previous one. `socassist audit verify` recomputes the chain
and names the first broken line: a changed decision ("reject" turned into "approve"), a removed,
reordered or replayed entry, a garbled line. `tests/test_audit.py` tries each.

A chain alone does not stop someone who rewrites the **whole** file: they can rebuild every
hash. Two answers, both outside the file:

* `SOCA_AUDIT_KEY`: the hashes become HMAC-SHA256 with a key kept out of the repository and
  of the data directory. A log rebuilt without the key does not verify (tested);
* `socassist audit head` prints the last hash; write it down elsewhere (a ticket, a chat
  message). A log that no longer reaches that hash was rewritten.

Strings are scanned for secrets before they are written, with the same rules as the output
guardrails plus the deployment's own secrets: the log is evidence, and evidence gets copied into
reports.

```bash
uv run socassist audit show [-i INC-…]   # oldest first
uv run socassist audit verify            # exit 1 and the broken line if the chain is broken
uv run socassist audit head              # the hash to keep elsewhere
uv run socassist case close CASE-… --root-cause "…" --resolution "…" --by alice
```

Tried on a real triage (Qwen4, honeytoken incident): one `triage` entry, 7 steps, 3 `auto`
(searches), 4 `approval` (block the address, fix the endpoint, rotate the secrets, notify),
chain intact.
