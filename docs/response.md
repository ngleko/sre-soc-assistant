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
