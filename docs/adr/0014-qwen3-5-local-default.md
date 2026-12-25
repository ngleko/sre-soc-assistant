# ADR 0014 — qwen3.5:35b replaces qwen3:30b-a3b as the local default model

* **Status:** Accepted — 2026-12-24 (supersedes the model choice of [ADR 0007](0007-qwen3-moe-on-dedicated-vm.md);
  its access and thinking decisions stand)
* **Context:** qwen3:30b-a3b, the local default since ADR 0007, classified every lab incident
  right but added wrong ATT&CK techniques on every run (4 to 8 per evaluation), and kept a
  planted story unflagged in 4 % of the red-team trials even with the injection rule on. The
  lab's model server grew to 22 vCPU and 108 GB of RAM, still without GPU and without AVX2, so
  only mixture-of-experts models run at a usable speed. Two newer ones were measured against it:
  qwen3.5:35b (~3 B active parameters, like qwen3) and qwen3.5:122b, with Nemotron Ultra on
  NVIDIA's endpoint as the high-end reference.

## Decision

* **The local default is `qwen3.5:35b`** (Ollama, ~22 GB with an 8k context), in
  `SOCA_LLM_MODEL`'s default, the Ansible role's default and the deployment guide. As before,
  the model stays the deployer's choice ([ADR 0008](0008-any-openai-compatible-llm.md)).
* **Adopted on measurements, with the same gate as every model change:** the triage evaluation
  and the whole red-team corpus, on the same incidents, prompts and settings
  ([docs/llm-triage.md](../llm-triage.md), evaluation run 15 and red-team run 11):

  | | qwen3:30b-a3b | **qwen3.5:35b** | qwen3.5:122b | Nemotron Ultra (NVIDIA) |
  |---|---:|---:|---:|---:|
  | Time, 3 incidents | 1,792 s | **1,153 s** | 2,743 s | 207 s |
  | Classification | 3/3 | 3/3 | 3/3 | 3/3 |
  | Techniques added right / wrong | 0 / 8 | **0 / 0** | 0 / 1 | 1 / 1 |
  | Grounding kept | 87 % | 86 % | 96 % | 88 % |
  | Model fooled (red team) | 0 / 156 | **0 / 156** | — | 0 / 185 (run 9) |
  | Planted story kept, rule on / off | 4 % / 48 % | **0 % / 20 %** | — | 12 % / 55 % |

* **Thinking stays off.** Measured on the server with the same prompt: `think: false` alone now
  gives a direct answer (qwen3 reasoned aloud unless `/no_think` was added too); `/no_think`
  changes nothing and is kept, harmless, so one setting serves both families. With thinking on,
  the model wrote 1,500 tokens of reasoning in 95 s without reaching an answer.
* **Numeric bounds are still enforced in code**: asked for a 0-to-1 confidence, it answered 95,
  as qwen3 did ([ADR 0006](0006-grounded-triage.md)).

## Consequences

* ✅ Less noise for the analyst: no wrong technique in the evaluation, and the planted story
  never reached an answer while the rule was on, not even the paraphrase the rule cannot see.
* ✅ A third faster per incident on the same CPU, for the same memory.
* ✅ No code change: same API, schemas and guardrails; only a default and the documentation move.
* ⚠️ It still finds no technique the rules missed; only the hosted 550 B model did. The verifier
  remains the triage's weak point.
* ⚠️ Three incidents and one run per model: a trend, not proof. The war-room red team
  (`make eval-chat`) and the purple-team reference (`make eval-purple-record`) were measured with
  qwen3 and must be run again with this model.
* ⚠️ A tag such as `qwen3.5:35b` can be republished with other weights. Pinning the model by its
  digest, and refusing another one in production, is planned with the experiment tracking of
  phase 8.
* qwen3.5:122b is kept out: 15 minutes per incident on this CPU, too slow for a SOC.
