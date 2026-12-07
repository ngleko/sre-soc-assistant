<div align="center">

# 🛡️ SRE/SOC Assistant

**An incident-response copilot for SOC teams that runs entirely on your own hardware.**

Real telemetry from an attack lab · deterministic detection first · a local LLM that explains and
plans · guardrails against prompt injection · humans approve every risky action, from chat.

[![CI](https://github.com/ngleko/sre-soc-assistant/actions/workflows/ci.yml/badge.svg)](https://github.com/ngleko/sre-soc-assistant/actions/workflows/ci.yml)
[![Security](https://github.com/ngleko/sre-soc-assistant/actions/workflows/security.yml/badge.svg)](https://github.com/ngleko/sre-soc-assistant/actions/workflows/security.yml)
![Python](https://img.shields.io/badge/python-3.12%20%7C%203.13-3776AB?logo=python&logoColor=white)
![LLM](https://img.shields.io/badge/LLM-qwen2.5%3A7b%20on%20Ollama-000000?logo=ollama&logoColor=white)
![SIEM](https://img.shields.io/badge/SIEM-Wazuh-3595F9)
[![Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

</div>

---

## Why

SOC analysts drown in alerts, work under time pressure, and every containment decision can break
production. LLMs can help (summarise, correlate, recall the right runbook), but an assistant that
reads attacker-controlled logs is itself an attack surface, and one that acts on its own is a
liability.

This project explores how to build that assistant **properly**:

| Principle | In practice |
|---|---|
| 🏠 **Local by default** | qwen2.5:7b and bge-m3 served by Ollama on a CPU-only VM. No log leaves the lab. ([ADR 0001](docs/adr/0001-local-llm-with-ollama.md)) |
| 📡 **Real telemetry** | A Docker attack lab monitored by **Wazuh**; scripted, replayable attacks. ([ADR 0002](docs/adr/0002-wazuh-as-siem.md)) |
| ⚙️ **Rules first, LLM second** | Detection and correlation are deterministic; the LLM only sees curated incidents. ([ADR 0003](docs/adr/0003-deterministic-detection-first.md)) |
| 🔒 **The LLM never executes** | It proposes from a closed action catalogue; a policy engine and a human decide. ([ADR 0004](docs/adr/0004-llm-never-executes.md)) |
| 💬 **Decisions where the team talks** | A Mattermost war room with approve / reject / modify / investigate buttons. ([ADR 0005](docs/adr/0005-chatops-war-room.md)) |
| 📏 **Measured, not claimed** | Grounding checks, red-team attack success rate, ATT&CK coverage, tokens and latency per incident. |

## Architecture

```mermaid
flowchart LR
    LAB["🧪 Attack lab<br/>targets + Wazuh agents"] --> WZ["🛡️ Wazuh<br/>rules · ATT&CK"]
    WZ --> COR["Correlate<br/>→ incidents"]
    COR --> GIN["Input<br/>guardrails"]
    GIN --> TRI["Grounded triage<br/>qwen2.5:7b + RAG"]
    TRI --> GOUT["Output<br/>guardrails"]
    GOUT --> POL{"Policy<br/>engine"}
    POL -->|risky| CHAT["💬 War room<br/>human approval"]
    POL -->|safe| EXE["Executor<br/>dry-run → lab"]
    CHAT -->|approved| EXE
    EXE --> AUD[("🔗 Audit log")]
    EXE -->|Active Response| LAB
```

More in [docs/architecture.md](docs/architecture.md): trust boundaries, incident state machine,
resource budget. Every tool is explained in [docs/tech-stack.md](docs/tech-stack.md).

## Status

| Phase | Status |
|---|:---:|
| 0 · Foundation: typed config, Ollama client with constrained output, CI | ✅ |
| 1 · Attack lab & real telemetry (Wazuh) | ✅ |
| 2 · Detection & correlation | 🚧 |
| 3 · Grounded LLM triage (RAG, case memory, grounding checks) | ⏳ |
| 4 · Guardrails & red teaming | ⏳ |
| 5 · Agentic pipeline & human-in-the-loop (LangGraph) | ⏳ |
| 6 · ChatOps war room & reporting (NIS2 / GDPR clocks) | ⏳ |
| 7 · Purple-team evaluation (ATT&CK Navigator coverage) | ⏳ |

Details in the [roadmap](docs/roadmap.md).

## The lab in action

Replayed intrusions, detected by Wazuh's stock rules and mapped to MITRE ATT&CK
(details in [lab/README.md](lab/README.md)):

| Alerts timeline | ATT&CK view |
|---|---|
| ![Wazuh events](docs/images/wazuh-events.png) | ![Wazuh MITRE ATT&CK](docs/images/wazuh-mitre-attack.png) |

Across the five lab scenarios Wazuh raises **47 alerts that it never links together**, and
the C2 beaconing and the 341 MB data upload raise **none at all**: they only exist among the
75 archived events.

## From 47 alerts to 2 incidents

Deterministic detection and correlation, no LLM involved: Wazuh alerts plus seven behavioural
rules over the archived events, grouped by shared entity and time. Three scenarios replayed
separately are linked back into one intrusion by the attacker's IP and the `deploy` account,
and every incident says **why** its signals were grouped
([how it works](docs/detection-and-correlation.md)).

```text
$ uv run socassist incidents --fixtures tests/fixtures/wazuh --detail
75 events (47 Wazuh alerts) -> 27 signals (9 from behavioural rules) -> 2 incident(s)

INC-a95c4c24 CRITICAL  score 15  09:23:40-09:26:16  srv-ssh-01
├── Kill chain: Initial Access > Execution > Persistence > Privilege Escalation > Defense Evasion
│   > Credential Access > Lateral Movement > Collection > Exfiltration > Impact
├── Signals (18)
│   ├── 09:23:40 WAZUH L5  sshd: Attempt to login using a non-existent user (x11)  T1110.001
│   ├── 09:23:48 WAZUH L12 Multiple authentication failures followed by a success. (x2)  T1078
│   ├── 09:23:52 RULES L10 SSH authorized_keys modified on srv-ssh-01  T1098.004
│   ├── 09:23:56 RULES L8  deploy archived data as root: `tar czf /tmp/.cache.tgz /srv/app`
│   ├── 09:26:01 RULES L10 srv-ssh-01: 13 cryptomining indicator(s)  T1496
│   ├── 09:26:15 RULES L12 srv-ssh-01 transferred 341 MB through the proxy to
│   │                      files.share-drop.example: possible exfiltration  T1567.002
│   └── ...
└── Why these signals were grouped
    ├── shared ip:203.0.113.45
    ├── shared user:deploy
    └── ...
```

Checked in CI against each scenario's ground truth: both compromised hosts found, every
attacker IP, domain and account recovered, ATT&CK technique recall 12/14.

## Quick start

Requirements: [uv](https://docs.astral.sh/uv/) and an Ollama server with `qwen2.5:7b` and
`bge-m3` (this project uses a lab VM reached over SSH).

```bash
git clone git@github.com:ngleko/sre-soc-assistant.git && cd sre-soc-assistant
make install                 # uv sync + pre-commit hooks
cp .env.example .env         # adjust if needed
make tunnel                  # forward the VM's Ollama to localhost:11434
make doctor                  # end-to-end check, including one structured LLM call
make check                   # lint + type-check + tests (no LLM needed)
make test-live               # tests against the real model
```

Full instructions, configuration reference and troubleshooting: [docs/user-guide.md](docs/user-guide.md).

Real output on the lab VM (4 vCPU, no GPU):

```text
[01:25:28] INFO     Structured output rejected (1 error(s)), retrying
                             socassist doctor
┏━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Check                    ┃ Result                                       ┃
┡━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ Ollama reachable         │ yes (http://localhost:11434/)                │
│ Model qwen2.5:7b         │ pulled                                       │
│ Model bge-m3             │ pulled                                       │
│ Context window (num_ctx) │ 8192                                         │
│ Structured probe         │ {'verdict': 'malicious', 'confidence': 0.95} │
│ Probe cost               │ 216 in / 39 out tokens, 4.5 s, 2 attempt(s)  │
└──────────────────────────┴──────────────────────────────────────────────┘
```

The rejected first attempt is the point: see below.

## Lessons already learned

- **Constrained decoding is not validation.** Given a JSON Schema, Ollama enforced the *shape* of
  the answer but still returned `"confidence": 80` for a field bounded to `0..1`. Every answer is
  validated with Pydantic, and the validation errors are fed back to the model for one retry.
- **Silent truncation is the default.** Ollama drops the *start* of prompts longer than the
  context window, which is exactly where the rules live. The client sets the window explicitly and
  flags any call that fills it.

## Project layout

```text
src/soc_assistant/   config, LLM client, ingest/ detection/ correlation/, CLI
tests/               offline tests (mocked LLM, recorded Wazuh data in tests/fixtures/)
docs/                user guide, architecture, roadmap, tech stack, ADRs, prototype audit
lab/                 Wazuh + monitored targets + telemetry replay (runs on the VM)
scripts/             operational helpers (SSH tunnel, ...)
```

## Origin

This project restarts from scratch a prototype built in 2.5 days by a team of three at an
OVHcloud cybersecurity hackathon (2026). The [prototype audit](docs/prototype-audit.md) explains
what was kept and why the rest was rewritten.

## License

[MIT](LICENSE)
