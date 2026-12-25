# Architecture Decision Records

Short documents that capture *why* the project looks the way it does
([format](https://adr.github.io/)). A decision is never edited after it is accepted:
a later ADR supersedes it.

| ADR | Decision | Status |
|---|---|---|
| [0001](0001-local-llm-with-ollama.md) | Run a local LLM (qwen2.5:7b on Ollama) | Amended by 0007, 0008 |
| [0002](0002-wazuh-as-siem.md) | Wazuh as the SIEM and telemetry backbone | Accepted |
| [0003](0003-deterministic-detection-first.md) | Deterministic detection first, LLM second | Accepted |
| [0004](0004-llm-never-executes.md) | The LLM proposes, a policy engine and a human dispose | Accepted |
| [0005](0005-chatops-war-room.md) | ChatOps war room (Mattermost) as the analyst interface | Accepted |
| [0006](0006-grounded-triage.md) | Grounded triage: narrow calls, closed choices, code-checked claims | Accepted |
| [0007](0007-qwen3-moe-on-dedicated-vm.md) | qwen3:30b-a3b on a dedicated lab VM, reached over two VPNs | Amended by 0008; model superseded by 0014 |
| [0008](0008-any-openai-compatible-llm.md) | The chat model is the deployer's choice: Ollama or any OpenAI-compatible server | Accepted |
| [0009](0009-langgraph-response-session.md) | Each response is a LangGraph session with one human checkpoint per action | Accepted |
| [0010](0010-war-room-trust-boundaries.md) | The war room trusts Mattermost for identity, and nothing else | Accepted |
| [0011](0011-continuous-watch.md) | `socassist watch`: incremental, incident-stable, budgeted, quiet about Internet noise | Accepted |
| [0012](0012-purple-team-evaluation.md) | Purple-team evaluation: benign activity, three configurations, a CI gate | Accepted |
| [0013](0013-organisation-context.md) | Organisation context, reviewed and sealed: routine work capped in detection, facts shown to the model | Accepted |
| [0014](0014-qwen3-5-local-default.md) | qwen3.5:35b replaces qwen3:30b-a3b as the local default model | Accepted |
