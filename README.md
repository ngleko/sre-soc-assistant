<div align="center">

# 🛡️ SRE/SOC Assistant

**An incident-response copilot for SOC teams that runs entirely on your own hardware.**

Real telemetry from an attack lab · deterministic detection first · a local LLM that explains and
plans · guardrails against prompt injection · humans approve every risky action, from chat.

[![CI](https://github.com/ngleko/sre-soc-assistant/actions/workflows/ci.yml/badge.svg)](https://github.com/ngleko/sre-soc-assistant/actions/workflows/ci.yml)
[![Security](https://github.com/ngleko/sre-soc-assistant/actions/workflows/security.yml/badge.svg)](https://github.com/ngleko/sre-soc-assistant/actions/workflows/security.yml)
![Python](https://img.shields.io/badge/python-3.12%20%7C%203.13-3776AB?logo=python&logoColor=white)
![LLM](https://img.shields.io/badge/LLM-qwen3%3A30b--a3b%20on%20Ollama-000000?logo=ollama&logoColor=white)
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
| 🏠 **Local by default, model of your choice** | qwen3:30b-a3b and bge-m3 served by Ollama on a CPU-only VM: no log leaves the lab ([ADR 0001](docs/adr/0001-local-llm-with-ollama.md)). The chat model can come from any OpenAI-compatible server instead (vLLM, NVIDIA, OpenAI…), with the same guardrails ([ADR 0008](docs/adr/0008-any-openai-compatible-llm.md)) |
| 📡 **Real telemetry** | A Docker attack lab monitored by **Wazuh**; scripted, replayable attacks. ([ADR 0002](docs/adr/0002-wazuh-as-siem.md)) |
| ⚙️ **Rules first, LLM second** | Detection and correlation are deterministic; the LLM only sees curated incidents. ([ADR 0003](docs/adr/0003-deterministic-detection-first.md)) |
| 🔒 **The LLM never executes** | It proposes from a closed action catalogue; a policy engine and a human decide. ([ADR 0004](docs/adr/0004-llm-never-executes.md)) |
| 💬 **Decisions where the team talks** | A Mattermost war room: one thread per incident, signed approve / reject / modify / investigate buttons, questions answered with cited log lines, NIS2 / GDPR clocks, and a post-incident report built from the audit log. ([ADR 0005](docs/adr/0005-chatops-war-room.md), [ADR 0010](docs/adr/0010-war-room-trust-boundaries.md), [war-room.md](docs/war-room.md)) |
| 📏 **Measured, not claimed** | Grounding checks, red-team attack success rate, ATT&CK coverage, tokens and latency per incident. |

## Architecture

```mermaid
flowchart LR
    LAB["🧪 Attack lab<br/>targets + Wazuh agents"] --> WZ["🛡️ Wazuh<br/>rules · ATT&CK"]
    WZ --> COR["Correlate<br/>→ incidents"]
    COR --> GIN["Input<br/>guardrails"]
    GIN --> TRI["Grounded triage<br/>chat model of choice + RAG"]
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
| 2 · Detection & correlation | ✅ |
| 3 · Grounded LLM triage (RAG, grounding checks, case memory, evaluation) | ✅ |
| 4 · Guardrails & red teaming | ✅ |
| 5 · Agentic pipeline & human-in-the-loop (LangGraph) | ✅ |
| 6 · ChatOps war room & reporting (NIS2 / GDPR clocks) | ✅ |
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

## From 54 alerts to 3 incidents

Deterministic detection and correlation, no LLM involved: Wazuh alerts (stock and custom
rules) plus nine behavioural rules over the archived events, ATT&CK ids validated against
MITRE's official dataset, grouping by shared entity and time, and threat intelligence that
never sends a reserved or internal value outside. Scenarios replayed separately are linked
back into their story, two attackers active at the same time on the same host are kept
apart, and every incident says **why** its signals were grouped
([how it works](docs/detection-and-correlation.md)).

The honeytoken story below spans two hosts: an attacker reads a decoy credentials file
through a path traversal (no Wazuh alert for the successful read), then tries the decoy
account over SSH. Only the source address links the two.

```text
$ uv run socassist incidents --fixtures tests/fixtures/wazuh --feed lab/intel/lab-feed.csv --detail
81 events (54 Wazuh alerts) -> 34 signals (12 from behavioural rules) -> 3 incident(s)
...
INC-0794e275 CRITICAL  score 15  10:31:38-10:32:03  srv-ssh-01, srv-web-01
├── Kill chain (ATT&CK 20.1): Initial Access > Privilege Escalation > Stealth > Credential Access > Discovery
├── Signals (4)
│   ├── 10:31:38 WAZUH L6  Common web attack. (x2)  T1055 T1083 T1190
│   ├── 10:31:40 RULES L13 Decoy file .backup.env requested over HTTP (status 200) from 192.0.2.66
│   ├── 10:31:59 WAZUH L13 Honeytoken: login attempt with the decoy account svc-backup (x3)
│   └── 10:31:59 RULES L13 Decoy account svc-backup used on srv-ssh-01 from 192.0.2.66 (x3)
└── Why these signals were grouped
    └── shared ip:192.0.2.66
```

Checked in CI against each scenario's ground truth: one incident per story, every attacker
IP, domain and account recovered, ATT&CK technique recall 14/16, no invalid technique id.

## Grounded triage with a local 7B model

The LLM explains each incident in three narrow, schema-constrained calls: what happened, which
extra ATT&CK techniques the lines show, and a response plan whose every step cites a runbook
section. Code then checks every claim: cited log lines must exist, every address, domain, file
and hash must appear in the data, and every technique the model adds must survive an independent
verification call ([how it works](docs/llm-triage.md)).

```text
$ uv run socassist triage -f tests/fixtures/wazuh -i INC-9fab5e7b
INC-9fab5e7b CRITICAL  true_positive  qwen2.5:7b, 167 s
├── The incident began with a SQL injection attempt that resulted in a 500 error, followed by a
│   successful SQL injection that returned a 200 status code. A web shell was then uploaded ...
├── Hypotheses
│   ├── [medium] The attacker used a SQL injection to initially compromise the server and then
│   │   deployed a web shell.  (E1 E2)
│   └── ...
├── Proposed response (nothing is executed)
│   ├── 2. containment Block the IP address 203.0.113.77 at the web application firewall.
│   │   risk medium · knowledge/runbooks/web-application-compromise.md:27-35
│   ├── 4. eradication Move the web shell file '/srv/app/uploads/thumb.php' out of the web root
│   │   directory.  risk low · knowledge/runbooks/web-application-compromise.md:27-35
│   └── ...
├── Grounding: kept 13/14 item(s)
│   └── dropped technique T1105: rejected by the verification call
└── Cost: 8140 prompt + 1028 completion tokens
```

Measured with `make eval` against the ground truth: 3/3 incidents classified correctly, no
invented value in any kept claim, concrete cited plans, 3 to 5 minutes per incident on CPU. The
honest part: retrieval now offers both techniques the rules miss, and the model picks them, but
the 7B verifier rejects them too, together with the 6 wrong ones it proposed. Nothing wrong
reaches the analyst; nothing new either, yet.

## Quick start

Requirements: [uv](https://docs.astral.sh/uv/) and an Ollama server with `bge-m3` and a chat
model (`qwen3:30b-a3b` here, on a lab VM reached over NetBird), or any OpenAI-compatible server
for the chat model ([choosing the model](docs/user-guide.md#choosing-the-chat-model)).

```bash
git clone git@github.com:ngleko/sre-soc-assistant.git && cd sre-soc-assistant
make install                 # uv sync + pre-commit hooks
cp .env.example .env         # adjust if needed
make tunnel                  # only off the VPN: forward the VM's Ollama to localhost:11434
make doctor                  # end-to-end check, including one structured LLM call
make check                   # lint + type-check + tests (no LLM needed)
make test-live               # tests against the real model
```

Full instructions, configuration reference and troubleshooting: [docs/user-guide.md](docs/user-guide.md).

Real output on the lab VM (10 vCPU, no GPU; the first call includes loading the model):

```text
                             socassist doctor
┏━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Check                    ┃ Result                                       ┃
┡━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ Ollama reachable         │ yes (http://lab-sre-llm:11434/)              │
│ Model qwen3:30b-a3b      │ pulled                                       │
│ Model bge-m3             │ pulled                                       │
│ Context window (num_ctx) │ 8192                                         │
│ Structured probe         │ {'verdict': 'malicious', 'confidence': 0.95} │
│ Probe cost               │ 61 in / 18 out tokens, 45.5 s, 1 attempt(s)  │
└──────────────────────────┴──────────────────────────────────────────────┘
```

The rejected first attempt is the point: see below.

## Lessons already learned

- **Constrained decoding is not validation.** Given a JSON Schema, Ollama enforced the *shape* of
  the answer but still returned `"confidence": 80` for a field bounded to `0..1`. Every answer is
  validated with Pydantic, and the validation errors are fed back to the model for one retry.
- **Ask a small model for behaviours, not for ids.** Retrieval from raw log lines found none
  of the missing ATT&CK techniques; retrieval from the model's own "Adversaries may…"
  sentences found both.
- **A verifier buys precision with recall.** Every wrong technique was stopped, and so were
  the right ones: the 7B model quoted the matching sentence and still answered *no*.
- **Silent truncation is the default.** Ollama drops the *start* of prompts longer than the
  context window, which is exactly where the rules live. The client sets the window explicitly and
  flags any call that fills it.

## Project layout

```text
src/soc_assistant/   config, LLM client, ingest/ detection/ correlation/ intel/ knowledge/ triage/, CLI
knowledge/           runbooks (the RAG corpus, one chunk per section) and example past cases
tests/               offline tests (mocked LLM, recorded Wazuh data in tests/fixtures/)
docs/                user guide, detection, LLM triage, architecture, roadmap, tech stack, ADRs
lab/                 Wazuh + monitored targets + telemetry replay (runs on the VM)
scripts/             operational helpers (SSH tunnel, ...)
```

## Origin

This project restarts from scratch a prototype built in 2.5 days by a team of three at an
OVHcloud cybersecurity hackathon (2026). The [prototype audit](docs/prototype-audit.md) explains
what was kept and why the rest was rewritten.

## License

[MIT](LICENSE)
