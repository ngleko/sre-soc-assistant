<div align="center">

# 🛡️ SRE/SOC Assistant

**An incident-response copilot for SOC teams: your model, your hardware or your API, people decide.**

Real telemetry from an attack lab · deterministic detection first · a local LLM that explains and
plans · guardrails against prompt injection · humans approve every risky action, from chat.

[![CI](https://github.com/ngleko/sre-soc-assistant/actions/workflows/ci.yml/badge.svg)](https://github.com/ngleko/sre-soc-assistant/actions/workflows/ci.yml)
[![Security](https://github.com/ngleko/sre-soc-assistant/actions/workflows/security.yml/badge.svg)](https://github.com/ngleko/sre-soc-assistant/actions/workflows/security.yml)
![Python](https://img.shields.io/badge/python-3.12%20%7C%203.13-3776AB?logo=python&logoColor=white)
![LLM](https://img.shields.io/badge/LLM-Ollama%20%7C%20OpenAI--compatible-000000?logo=ollama&logoColor=white)
![SIEM](https://img.shields.io/badge/SIEM-Wazuh-3595F9)
[![Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**Stack** ·
![LangGraph](https://img.shields.io/badge/LangGraph-1C3C3C?logo=langgraph&logoColor=white)
![Pydantic](https://img.shields.io/badge/Pydantic-E92063?logo=pydantic&logoColor=white)
![Starlette](https://img.shields.io/badge/Starlette-4051B5)
![Typer](https://img.shields.io/badge/Typer-000000)
![Ollama](https://img.shields.io/badge/Ollama-000000?logo=ollama&logoColor=white)
![Wazuh](https://img.shields.io/badge/Wazuh-3595F9?logo=wazuh&logoColor=white)
![Mattermost](https://img.shields.io/badge/Mattermost-0058CC?logo=mattermost&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-2496ED?logo=docker&logoColor=white)

**Security & supply chain** ·
![Semgrep](https://img.shields.io/badge/Semgrep-1B2A3A?logo=semgrep&logoColor=white)
![gitleaks](https://img.shields.io/badge/gitleaks-CC3333)
![Trivy](https://img.shields.io/badge/Trivy-1904DA?logo=trivy&logoColor=white)
![Checkov](https://img.shields.io/badge/Checkov-6E3FF3)
![zizmor](https://img.shields.io/badge/zizmor-4B32C3)
![pip-audit](https://img.shields.io/badge/pip--audit-3776AB)
![hadolint](https://img.shields.io/badge/hadolint-2496ED)
![Syft SBOM](https://img.shields.io/badge/Syft%20SBOM-0B5394)
![Sigstore cosign](https://img.shields.io/badge/Sigstore%20cosign-5B5BD6?logo=sigstore&logoColor=white)
![SLSA provenance](https://img.shields.io/badge/SLSA%20provenance-2E7D32)

**Deployment & CI** ·
![Terraform](https://img.shields.io/badge/Terraform-844FBA?logo=terraform&logoColor=white)
![Ansible](https://img.shields.io/badge/Ansible-EE0000?logo=ansible&logoColor=white)
![Proxmox VE](https://img.shields.io/badge/Proxmox%20VE-E57000?logo=proxmox&logoColor=white)
![nftables](https://img.shields.io/badge/nftables-555555)
![NetBird](https://img.shields.io/badge/NetBird-F68330)
![Intune](https://img.shields.io/badge/Intune-0078D4)
![GitHub Actions](https://img.shields.io/badge/GitHub%20Actions-2088FF?logo=githubactions&logoColor=white)
![Dependabot](https://img.shields.io/badge/Dependabot-025E8C?logo=dependabot&logoColor=white)

**New here?** [Try it in 10 minutes](#quick-start) on the recorded attacks, no lab needed ·
[From zero to a deployment](docs/getting-started.md) ·
[What it does, end to end](docs/product-guide.md) · [What to read next](#documentation)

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
| 🏠 **Self-hosted or API, model of your choice** | Any model behind Ollama or an OpenAI-compatible API (vLLM, llama.cpp, a hosted endpoint), with the same guardrails ([ADR 0008](docs/adr/0008-any-openai-compatible-llm.md)). Self-hosted, no log leaves your network ([ADR 0001](docs/adr/0001-local-llm-with-ollama.md)); hosted, identities are pseudonymised first |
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
| 7 · Continuous operation on a real Wazuh, purple-team evaluation (false positives, ATT&CK Navigator) | 🚧 |
| 8 · Production hardening (production mode, personal-data retention, packaging) | ⏳ |

Details in the [roadmap](docs/roadmap.md).

## Demo: the whole product in six steps

Everything below runs on this repository's recorded lab data, no Wazuh needed; steps 3 to 5
need a model (`.env`, `socassist doctor --probe`), step 4 Docker. The outputs are from real
runs, shortened to fit (tables condensed to one line per incident).

**1. From 54 alerts to 3 incidents**, deterministic, no model:

```text
$ socassist incidents -f tests/fixtures/wazuh --feed lab/intel/lab-feed.csv
81 events (54 Wazuh alerts) -> 34 signals (12 from behavioural rules) -> 3 incident(s)
INC-a1672154  critical  srv-ssh-01              203.0.113.45, deploy, pool.xmr-mining…   10 tactics
INC-41270d33  critical  srv-web-01              203.0.113.77, www-data, telemetry.cdn…    6 tactics
INC-0794e275  critical  srv-ssh-01, srv-web-01  192.0.2.66                                5 tactics
```

Add `--detail` for each incident's signals, kill chain and **why** they were grouped.

**2. Ordinary work stays out of the war room.** A backup, a deployment and a maintenance look
like attacks to any rule; the team's reviewed and sealed organisation context
([ADR 0013](docs/adr/0013-organisation-context.md)) says they are routine:

```text
$ socassist incidents -f tests/fixtures/wazuh-benign                  # without context
INC-d445dd4d critical · INC-48360b98 critical · INC-d8c285ef medium · INC-4eb8dbfb medium
$ SOCA_CONTEXT_FILE=lab/context/organisation.yaml socassist incidents -f tests/fixtures/wazuh-benign
INC-d8c285ef medium   · INC-4eb8dbfb low      · INC-d445dd4d low      · INC-48360b98 low
```

The last medium one (a user's two password typos) is left to the analyst, on purpose.

**3. Grounded triage** by the local model, every claim checked:

```text
$ socassist triage -f tests/fixtures/wazuh -i INC-0794e275 --feed lab/intel/lab-feed.csv
INC-0794e275 CRITICAL  true_positive  qwen3:30b-a3b, 337 s
├── The attacker attempted to exploit a public-facing web application on srv-web-01 by requesting
│   sensitive files (E1, E2) and a decoy configuration file (.backup.env) (E3), then tried to log in
│   to srv-ssh-01 using a decoy account (svc-backup) from the same IP (E4, E5). ...
├── ATT&CK: 4 from rules
│   ├── + T1110.003 Password Spraying ...  (E4 E5)
│   └── + T1003.008 /etc/passwd and /etc/shadow ...  (E1 E2)
├── Proposed response (nothing is executed)
│   ├── 1. triage      search logs for 192.0.2.66 across all hosts · knowledge/runbooks/honeytoken-trip.md:16-27
│   ├── 3. containment block 192.0.2.66 at firewall  block_ip → ip:192.0.2.66 · risk medium · …:28-34
│   └── ... 6 steps, each citing a runbook section
├── Guardrails
│   └── block_ip ip:192.0.2.66: risk raised from low to medium
└── Grounding: kept 14/15 item(s)
    └── dropped technique T1056.003: rejected by the verification call
```

**4. The war room**: `make demo INCIDENT=INC-0794e275` starts Mattermost on
http://localhost:8065, opens the incident's thread (triage card, NIS2 and GDPR clocks, first
decision) and serves its buttons. Sign in as `alice` (analyst) to approve, reject, modify or
investigate each step, ask `@socassist did 192.0.2.66 touch other hosts?` in the thread, and as
`carol` (lead) to rule on the regulatory clocks. Every button is signed; nothing runs without a
person ([docs/war-room.md](docs/war-room.md)).

**5. Report and proof**, from the audit log only:

```bash
SOCA_DATA_DIR=.data/demo socassist report -i INC-0794e275 -f tests/fixtures/wazuh --post
SOCA_DATA_DIR=.data/demo socassist audit verify     # hash chain intact, or where it breaks
```

**6. Measure it**, attacks and benign activity, rules only vs model vs guardrails:

```text
$ make eval-purple-check          # replays recorded qwen3 answers, no model needed
| Configuration | Attacks detected | Benign kept quiet | Classification right |
| rules         | 6/6 (100 %)      | 3/4               | 6/7                  |
| guarded       | 6/6 (100 %)      | 3/4               | 6/7                  |
Every metric reaches the baseline.
```

New to all this? The [handbook](docs/handbook.md) explains every step above from scratch.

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

## Grounded triage, every claim checked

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

This early run used a 7 B model on a CPU. Measured with `make eval` against the ground truth: 3/3 incidents classified correctly, no
invented value in any kept claim, concrete cited plans, 3 to 5 minutes per incident on CPU. The
honest part: retrieval now offers both techniques the rules miss, and the model picks them, but
the 7B verifier rejects them too, together with the 6 wrong ones it proposed. Nothing wrong
reaches the analyst; nothing new either. With ~30 B models the verifier judges instead of
rejecting everything, and grounding keeps 85 to 95 % of the claims
([all runs](docs/llm-triage.md#6-evaluation-socassist-eval-make-eval)).

## Quick start

### What you need

| Need | What for | Where to get it |
|---|---|---|
| Linux or macOS with `git` and `make` | clone and run the helpers | your package manager |
| [uv](https://docs.astral.sh/uv/getting-started/installation/) | installs Python 3.12 and the locked dependencies by itself | `curl -LsSf https://astral.sh/uv/install.sh \| sh` |
| A chat model, of your choice | the triage and the answers in the war room | **self-hosted**: [Ollama](https://ollama.com), vLLM, llama.cpp, LM Studio, on this machine or a server; **or hosted**: any OpenAI-compatible API with a key (NVIDIA, OpenAI, Mistral...) |
| Docker with Compose | only for the war room (`make demo`) and the Wazuh lab | [docs.docker.com](https://docs.docker.com/engine/install/) |

You do **not** need the attack lab: the attacks it ran (an SSH brute force followed by mining and
exfiltration, a web shell beaconing to its controller, a decoy credential being used) were recorded from Wazuh into
`tests/fixtures/wazuh`, and every command below replays them. Use only synthetic data like
these with a hosted model.

**Which model?** Your choice. It needs structured output (a JSON Schema for the answer) and an
8k-token context. On our recorded incidents, ~30 B models triaged well; a 7 B model classified
correctly but its checks were much weaker, so below about 30 B parameters expect a poorer job
([measurements](docs/user-guide.md#2-prerequisites)).

### Try it in 10 minutes

**1. Install** (about a minute):

```bash
git clone git@github.com:ngleko/sre-soc-assistant.git && cd sre-soc-assistant
make install                 # uv sync + pre-commit hooks; nothing to activate, prefix with uv run
uv run socassist --version   # socassist 0.1.0
```

**2. Point it at your model**: `cp .env.example .env`, then fill in **one** of its two blocks
(`.env` stays on your machine; git ignores it):

```bash
# A) Ollama, here or on another machine you can reach
SOCA_LLM_PROVIDER=ollama
SOCA_OLLAMA_HOST=http://localhost:11434
SOCA_LLM_MODEL=<model>                  # e.g. one you pulled: ollama pull <model>

# B) any OpenAI-compatible server, hosted or yours
SOCA_LLM_PROVIDER=openai
SOCA_LLM_BASE_URL=https://<server>/v1
SOCA_LLM_MODEL=<model>
SOCA_LLM_API_KEY=<key>
SOCA_LLM_PROMPT_SUFFIX=
```

`uv run socassist doctor` then checks that the model answers in the expected format. If the
server is on another network, reach it as you usually do (a VPN, or `make tunnel` over SSH:
[user guide, section 5](docs/user-guide.md#5-reaching-a-remote-model-server-or-lab)).

**3. Detect, then triage** the recorded attacks:

```bash
uv run socassist incidents -f tests/fixtures/wazuh   # 54 alerts -> 3 incidents, rules only, instant
uv run socassist triage -f tests/fixtures/wazuh      # the model explains each one, 20-30 s each
```

`incidents` shows what deterministic rules found, with ATT&CK tactics. `triage` adds the model's
summary, hypotheses and response plan; every claim cites the log lines it rests on, and the
*Grounding* line says how many claims survived that check. Without Ollama the knowledge base
uses keyword search only, and says so.

**4. Decide in the war room**:

```bash
make demo                    # Mattermost on http://localhost:8065, then an incident's thread
```

Sign in as `alice` or `bob` (analysts) or `carol` (lead); the passwords are in
`lab/mattermost/.env`. Approve, reject, modify or investigate each step, ask
`@socassist <question>` in the thread, let carol decide the NIS2 / GDPR clocks, then write the
report with the command `make demo` prints. `make demo RESET=1` starts over; `make chat-down`
stops Mattermost.

**5. Use it from any terminal, without `uv run`** (optional): `scripts/install.sh` (or
`make install-cli`) installs the `socassist` command, its manual page and Tab completion, and
points `SOCA_HOME` at this folder in your shell's start-up file (bash, zsh or fish, in a marked
block). Open a new terminal: `socassist doctor` works from anywhere. `scripts/install.sh --help`
lists the options; `make uninstall-cli` removes it all. `socassist --help`,
`socassist <command> --help` and `man socassist` describe every command.

**Every command, option and `make` target** is in the manual page, with examples that run as is
on the recorded attacks: `man socassist` once installed, or `man ./man/man1/socassist.1` from
the repository; `make help` lists the targets.

### Adding the optional parts

Each part is independent: add the ones you need, in any order. The [user guide](docs/user-guide.md)
has every setting.

**Embeddings: semantic search in the runbooks.** Without them the knowledge base matches
keywords only. They come from an Ollama server (this machine or the one of your chat model),
even when the chat model is a hosted API:

```bash
ollama pull bge-m3                        # on the Ollama server (SOCA_EMBED_MODEL, any embedding model)
make kb                                   # once: embed runbooks + ATT&CK (~5 min on CPU, cached in .data/kb/)
uv run socassist kb search "binary named like a kernel thread" --kind attack
```

**The Wazuh lab: live alerts and real attacks.** Wazuh, two monitored targets and six
replayable attacks, in Docker on this machine or on a server ([lab/README.md](lab/README.md)):

```bash
cd lab && scripts/provision-host.sh && scripts/bootstrap.sh   # once, on the lab host (Ubuntu)
replay/replay.py ssh-bruteforce-ato                            # play an attack
cd .. && make wazuh-ca                                         # the lab's CA, to verify its TLS
make wazuh-reader                         # a read-only indexer account, stored in .env
uv run socassist incidents --since now-1h                      # live: no -f
```

A lab on another machine: `make lab-sync` copies `lab/` there and `make tunnel-wazuh` brings
its ports to `localhost` (both use `SOCA_VM_SSH`).

**Mattermost: the war room.** A thread per incident, decisions with signed buttons, questions
to the bot, regulatory clocks. `make demo` does all of this on the recorded attacks; by hand:

```bash
make chat-up                              # Mattermost in Docker on http://localhost:8065: team, channels, analysts, bot
# copy MM_BOT_TOKEN and SOC_ACTION_KEY of lab/mattermost/.env into .env as
# SOCA_CHAT_TOKEN and SOCA_CHAT_ACTION_KEY
uv run socassist chat check               # the bot reaches its channels
uv run socassist chat serve               # leave running: receives the clicks and the questions
uv run socassist chat post -i <incident>  # in another terminal: open an incident's thread
```

Without the lab, add `-f tests/fixtures/wazuh` to `serve` and `post`.

**Continuous mode.** `uv run socassist watch` replaces `chat post`: it reads the indexer every
minute, triages new incidents within an hourly budget, updates the thread of an incident that
grows, and keeps Internet background noise (failed logins) in one thread per host
([ADR 0011](docs/adr/0011-continuous-watch.md)). Try it first with `--dry-run --once`.

**The executor: containment for real.** By default approved actions are only recorded
(`dry_run`). With the `wazuh` executor, approved steps really run on the incident's agents
through Wazuh Active Response: evidence collection, address block, host isolation, account
lock-out and file quarantine, each confirmed by the agent and undoable, with a least-privilege
API account. In the lab:

```bash
cd lab && scripts/upgrade-targets.sh && scripts/reload-rules.sh && scripts/create-api-user.sh
cd .. && make wazuh-api-cert              # pin the API's certificate
# in .env: SOCA_RESPONSE_EXECUTOR=wazuh, SOCA_WAZUH_API_PASSWORD=<WAZUH_SOC_API_PASSWORD of lab/.env>,
#          SOCA_WAZUH_API_CERT=.lab/wazuh-api.pem
```

Every action still goes through the policy and, when risky, through people
([response.md](docs/response.md)). On your own Wazuh: [active-response.md](docs/active-response.md).

**Development checks**: `make check` (lint, types, tests; no model needed) and `make test-live`
(against the model of `.env`).

## Documentation

| To... | Read |
|---|---|
| go from an empty machine to a running deployment, step by step, with a check after each | [docs/getting-started.md](docs/getting-started.md) |
| learn everything from scratch, in order: SOC basics, every part, the lab, a first hour | [docs/handbook.md](docs/handbook.md) |
| understand what the product does for a SOC, end to end, in a few pages | [docs/product-guide.md](docs/product-guide.md) |
| deploy it in a company as services, roll it out, operate it | [docs/deployment.md](docs/deployment.md) |
| install, configure (every `SOCA_*` setting), run every command, troubleshoot | [docs/user-guide.md](docs/user-guide.md) |
| understand the design: principles, flows, code map, each technique, trust boundaries | [docs/architecture.md](docs/architecture.md), [docs/tech-stack.md](docs/tech-stack.md) |
| see how alerts become incidents | [docs/detection-and-correlation.md](docs/detection-and-correlation.md) |
| see how the model triages without inventing (grounding, pseudonyms, guardrails) | [docs/llm-triage.md](docs/llm-triage.md) |
| see how a response is approved and run | [docs/response.md](docs/response.md) |
| let it act on your Wazuh agents (install, scope, break-glass) | [docs/active-response.md](docs/active-response.md) |
| run the Mattermost war room | [docs/war-room.md](docs/war-room.md) |
| show the product to others in 10 minutes | [docs/demo.md](docs/demo.md) |
| know why each design choice was made | [docs/adr/](docs/adr/) |
| check the versions of every tool in use and how they are watched, audit the project | [docs/tool-inventory.md](docs/tool-inventory.md), [docs/security-audit.md](docs/security-audit.md) |
| follow what is done and what comes next | [docs/roadmap.md](docs/roadmap.md), [CHANGELOG.md](CHANGELOG.md) |
| contribute, report a vulnerability | [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md) |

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
src/soc_assistant/   the socassist package: ingest/ detection/ correlation/ intel/ knowledge/ triage/
                     (detect and explain), response/ (policy, LangGraph session, executors, audit),
                     chat/ (Mattermost war room), context.py, watch.py, purple.py, report.py, cli.py
knowledge/           runbooks (the RAG corpus, one chunk per section) and example past cases
tests/               offline tests (mocked LLM, recorded Wazuh data in tests/fixtures/)
evals/               red-team corpus (prompt injections), purple-team recorded answers and baseline
docs/                handbook, architecture, deployment, user guide, design documents, ADRs
deploy/systemd/      hardened services for socassist watch and chat serve
lab/                 Wazuh, monitored targets, attacks and benign scenarios, a fictional
                     organisation context; Mattermost war room (Docker)
man/                 socassist(1), generated from the CLI (make man)
scripts/             demo from zero, SSH tunnel, helpers
```

## Origin

This project restarts from scratch a prototype built in 2.5 days by a team of three at an
OVHcloud cybersecurity hackathon (2026). The [prototype audit](docs/prototype-audit.md) explains
what was kept and why the rest was rewritten.

## License

[MIT](LICENSE)
