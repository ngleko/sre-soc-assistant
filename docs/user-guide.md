# User & operator guide

How to install, configure, run, test and troubleshoot the assistant. This guide grows with each
roadmap phase: sections marked ⏳ describe what will be added and are filled in when the
feature lands.

- [1. Concepts in two minutes](#1-concepts-in-two-minutes)
- [2. Prerequisites](#2-prerequisites)
- [3. Installation](#3-installation)
- [4. Configuration reference](#4-configuration-reference)
- [5. Connecting to the model (tunnel)](#5-connecting-to-the-model-tunnel)
- [6. Using the CLI](#6-using-the-cli)
- [7. Testing](#7-testing)
- [8. Quality gates & CI](#8-quality-gates--ci)
- [9. Day-to-day development workflow](#9-day-to-day-development-workflow)
- [10. Operating the lab VM](#10-operating-the-lab-vm)
- [11. The SOC lab (Wazuh)](#11-the-soc-lab-wazuh)
- [12. Troubleshooting](#12-troubleshooting)
- [13. Coming with the next phases](#13-coming-with-the-next-phases)

---

## 1. Concepts in two minutes

```text
 your laptop                         VPN (NetBird)                 lab VM "lab-sre-llm" (Proxmox)
┌────────────────────────────────┐                               ┌──────────────────────────────────┐
│ socassist (this project)       │ ── :11434 ──────────────────▶ │ Ollama                           │
│  → http://<vm>:11434           │                               │   qwen3:30b-a3b (reasoning)      │
│ Firefox                        │ ── :443 ────────────────────▶ │   bge-m3        (embeddings)     │
│  → https://<vm>                │                               │ Wazuh dashboard, indexer, manager│
│ make tunnel-wazuh (SSH :22)    │ ── :22 → indexer :9200 ─────▶ │ lab targets (Docker)             │
└────────────────────────────────┘                               └──────────────────────────────────┘
```

- The **code** runs on your laptop (or the VM); the **models** always run on the VM.
- `<vm>` is the VM's name on the VPN: `lab-sre-llm.netbird.selfhosted` on **NetBird**, the
  default. The VM is also in a **Tailscale** tailnet (`lab-sre-llm`), usable only from a laptop
  on that same tailnet. Its firewall denies everything else, and the Docker ports are
  bound to the VPN addresses only: nothing is exposed to the Internet or to the host's LAN.
- Without a VPN, SSH tunnels still work: `make tunnel` (Ollama) and `make tunnel-wazuh`.
- Every LLM answer is constrained to a JSON Schema **and** validated by Pydantic; an invalid answer
  is sent back to the model with the list of errors, once.

## 2. Prerequisites

| Need | Why | Check |
|---|---|---|
| Linux or macOS, `git`, `make` | build & helpers | `git --version` |
| [uv](https://docs.astral.sh/uv/getting-started/installation/) | Python & dependencies | `uv --version` |
| NetBird on the laptop, joined to the VM's network | reach the VM | `ping lab-sre-llm.netbird.selfhosted` |
| SSH access to the lab VM (`leonce@lab-sre-llm.netbird.selfhosted`) | lab operations | `ssh leonce@lab-sre-llm.netbird.selfhosted true` |
| On the VM: Ollama with `qwen3:30b-a3b` and `bge-m3` | the models | `curl http://lab-sre-llm.netbird.selfhosted:11434/api/tags` |

uv installs the right Python (3.12) by itself; no system Python setup is needed.

## 3. Installation

```bash
git clone git@github.com:ngleko/sre-soc-assistant.git
cd sre-soc-assistant
make install          # = uv sync (creates .venv, installs locked deps) + pre-commit install
cp .env.example .env  # optional: local settings
```

`uv run socassist version` should print the version. You never need to activate `.venv`:
prefix commands with `uv run`.

## 4. Configuration reference

Settings come from, in order of priority: environment variables → `.env` file → defaults.
All variables use the `SOCA_` prefix. They are defined and validated in
`src/soc_assistant/config.py`; invalid values stop the program at startup with a clear error.

| Variable | Default | Meaning |
|---|---|---|
| `SOCA_LLM_PROVIDER` | `ollama` | Chat backend: `ollama` (native API at `SOCA_OLLAMA_HOST`) or `openai` (any OpenAI-compatible server at `SOCA_LLM_BASE_URL`), see [ADR 0008](adr/0008-any-openai-compatible-llm.md) |
| `SOCA_OLLAMA_HOST` | `http://localhost:11434` | Ollama URL: `http://lab-sre-llm.netbird.selfhosted:11434` on the VPN, `localhost` through `make tunnel`. Serves the embeddings in every case, and the chat model when the provider is `ollama` |
| `SOCA_LLM_BASE_URL` | *(none)* | `openai` provider: API base, e.g. `https://integrate.api.nvidia.com/v1` or `http://gpu01:8000/v1` (vLLM) |
| `SOCA_LLM_API_KEY` | *(none)* | `openai` provider: bearer token. In `.env` only, never committed |
| `SOCA_LLM_MODEL` | `qwen3:30b-a3b` | Chat model, named as the server names it (`qwen3:30b-a3b` on Ollama, `qwen/qwen4-35b-a3b` on NVIDIA) |
| `SOCA_LLM_THINK` | `false` | Reasoning models: `false` asks for a direct answer (Ollama `think: false`, OpenAI `reasoning_effort: "none"`); empty/`null` sends nothing |
| `SOCA_LLM_PSEUDONYMISE` | `auto` | Accounts, e-mails, internal addresses and secrets sent to the model as tokens (`USER_1`…), values restored in the answer; `auto` = on for `openai` (hosted), off for `ollama` |
| `SOCA_LLM_PROMPT_SUFFIX` | `/no_think` | Added to the last user message (qwen3's soft switch). **Set it empty for any other model** |
| `SOCA_LLM_JSON_MODE` | `response_format` | `openai` provider: where the JSON Schema goes, `response_format` (OpenAI) or `guided_json` (vLLM, NIM) |
| `SOCA_LLM_MAX_TOKENS` | `4096` | `openai` provider: answer length limit |
| `SOCA_LLM_MAX_HTTP_RETRIES` | `5` | `openai` provider: retries on HTTP 429 (rate limit) and 5xx, honouring `Retry-After` |
| `SOCA_LLM_EXTRA_BODY` | `{}` | `openai` provider: extra request fields for one server, as JSON |
| `SOCA_EMBED_MODEL` | `bge-m3` | Embedding model |
| `SOCA_NUM_CTX` | `8192` | Context window in tokens (min 2048). Larger = more RAM and slower |
| `SOCA_TEMPERATURE` | `0.0` | Sampling temperature; 0 = deterministic |
| `SOCA_SEED` | `42` | Random seed, for reproducible answers |
| `SOCA_KEEP_ALIVE` | `30m` | How long Ollama keeps the model in RAM after a call |
| `SOCA_REQUEST_TIMEOUT_S` | `900` | HTTP timeout; CPU inference is slow |
| `SOCA_STRUCTURED_MAX_RETRIES` | `1` | Retries when an answer fails validation (0–3) |
| `SOCA_LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING`, `ERROR` |
| `SOCA_WAZUH_INDEXER_URL` | `https://localhost:9200` | Wazuh indexer API (through `make tunnel-wazuh`) |
| `SOCA_WAZUH_INDEXER_USER` | `admin` | Indexer user |
| `SOCA_WAZUH_INDEXER_PASSWORD` | *(none)* | Indexer password: set it in your shell, never in a committed file |
| `SOCA_WAZUH_CA_CERT` | *(none)* | CA used to verify the indexer certificate (`make wazuh-ca` → `.lab/wazuh-root-ca.pem`) |
| `SOCA_WAZUH_TLS_SERVER_NAME` | *(none)* | Name in the certificate when reached through a tunnel (`wazuh.indexer` in the lab) |
| `SOCA_CHAT_URL` | `http://localhost:8065` | The Mattermost war room ([war-room.md](war-room.md)) |
| `SOCA_CHAT_TOKEN` | *(none)* | The bot's token (`MM_BOT_TOKEN` of `lab/mattermost/.env`) |
| `SOCA_CHAT_TEAM` / `SOCA_CHAT_CHANNEL` | `soc` / `soc-incidents` | Where the incident threads go |
| `SOCA_CHAT_LEADS_CHANNEL` | `soc-leads` | Private channel whose members are the leads |
| `SOCA_CHAT_ACTION_KEY` | *(none)* | Signs the buttons (`SOC_ACTION_KEY` of `lab/mattermost/.env`); without it, no buttons |
| `SOCA_CHAT_MAX_QUESTIONS` | `20` | Questions the bot answers per incident in the thread |
| `SOCA_CHAT_QUESTION_MAX_CHARS` | `500` | Longer questions are not run |
| `SOCA_NIS2_ENTITY` | `false` | The organisation is an essential or important NIS2 entity: NIS2 clocks |
| `SOCA_CHAT_TICK_S` | `60` | How often `chat serve` checks the regulatory clocks |
| `SOCA_CHAT_LISTEN` / `SOCA_CHAT_PORT` | `172.31.0.1` / `8090` | Where `chat serve` listens: the war-room network's gateway |
| `SOCA_CHAT_CALLBACK_URL` | `http://soc-assistant:8090` | The server as Mattermost reaches it |
| `SOCA_CHAT_MATTERMOST_ADDRESS` | `172.31.0.10` | The only address `chat serve` accepts calls from |
| `SOCA_RESPONSE_EXECUTOR` | `dry_run` | `wazuh`: run approved `block_ip` steps on the lab agents ([response.md](response.md#5-executors-responseexecutorpy)) |
| `SOCA_WAZUH_API_URL` | `https://localhost:55000` | Wazuh manager API, through `make tunnel-wazuh` |
| `SOCA_WAZUH_API_USER` | `soc-assistant` | The executor's least-privilege API account (`lab/scripts/create-api-user.sh`) |
| `SOCA_WAZUH_API_PASSWORD` | *(none)* | Its password (`WAZUH_SOC_API_PASSWORD` of lab/.env) |
| `SOCA_WAZUH_API_CERT` | *(none)* | The API's pinned certificate (`make wazuh-api-cert` → `.lab/wazuh-api.pem`) |
| `SOCA_RESPONSE_VERIFY_TIMEOUT_S` | `90` | Wait for every agent's confirmation alert |
| `SOCA_WAZUH_VERIFY_TLS` | `true` | Turn TLS verification off (avoid; use the CA instead) |
| `SOCA_INTERNAL_NETWORKS` | RFC 1918 + loopback | JSON list of our networks; addresses outside are "external" |
| `SOCA_MIN_ALERT_LEVEL` | `3` | Wazuh alerts below this level are ignored |
| `SOCA_ENTITY_WINDOW_H` | `24` | Signals sharing an IP, account, domain or hash within this many hours are linked |
| `SOCA_HOST_GAP_MIN` | `15` | Signals on one host closer than this are linked (0 = never), unless they come from different attackers |
| `SOCA_HONEYTOKEN_USERS` | `["svc-backup"]` | JSON list of decoy accounts (lab default) |
| `SOCA_HONEYTOKEN_FILES` | `[".backup.env"]` | JSON list of decoy file names (lab default) |
| `SOCA_INTEL_FEEDS` | `[]` | JSON list of local CSV feeds, e.g. `["lab/intel/lab-feed.csv"]` |
| `SOCA_VIRUSTOTAL_API_KEY` | *(none)* | Enables VirusTotal lookups of external IPs, domains, hashes |
| `SOCA_ABUSEIPDB_API_KEY` | *(none)* | Enables AbuseIPDB lookups of external IPs |
| `SOCA_MALWAREBAZAAR_API_KEY` | *(none)* | Enables MalwareBazaar lookups of file hashes |
| `SOCA_INTEL_MAX_LOOKUPS` | `20` | Maximum external lookups per run |
| `SOCA_KNOWLEDGE_DIR` | `knowledge` | Folder holding `runbooks/*.md` |
| `SOCA_KB_INTEGRITY` | `enforce` | Runbooks and past cases not matching `knowledge/MANIFEST.sha256`: left out (`enforce`), loaded with a warning (`warn`), not checked (`off`) |
| `SOCA_KB_MANIFEST_SHA256` | — | Hash of the manifest itself, pinned outside the repository (printed by `kb seal`) |
| `SOCA_DATA_DIR` | `.data` | Local state: embedding cache, evaluation reports (git-ignored) |
| `SOCA_RETRIEVAL_K` | `6` | Runbook sections offered to the plan |
| `SOCA_ATTACK_CANDIDATES` | `12` | ATT&CK techniques offered to the mapping call |
| `SOCA_SIMILAR_CASES` | `2` | Resolved past cases offered to the plan (0 = none) |
| `SOCA_TRIAGE_VERIFY_TECHNIQUES` | `true` | Check each technique the LLM adds with a second, short call |
| `SOCA_TRIAGE_OFFER_RULE_VARIANTS` | `false` | Also offer the LLM other sub-techniques of techniques the rules found (almost always wrong in the evaluations) |
| `SOCA_TRIAGE_INVESTIGATE` | `true` | Before the plan, let the model run read-only lookups on the incident's entities ([response.md](response.md)) |
| `SOCA_INVESTIGATION_MAX_CALLS` | `4` | Lookups per incident (0 to 10) |
| `SOCA_APPROVAL_TIMEOUT_MIN` | `60` | Minutes to answer a checkpoint of the response session; later is a rejection |
| `SOCA_REVIEW_MAX_INVESTIGATIONS` | `2` | Questions per proposed action; one more rejects it (0 to 5) |
| `SOCA_TRIAGE_DISMISS_MAX_SEVERITY` | `medium` | Highest rule severity the LLM may call a false positive; above it the answer becomes `undetermined` for an analyst |
| `SOCA_AUDIT_KEY` | — | Key of the audit log's HMAC chain; keep it outside the repository and `.data` ([response.md](response.md)) |
| `SOCA_RESPONSE_TWO_PERSON_TARGETS` | `[]` | JSON list of crown jewels: any change on them needs two different approvers ([response.md](response.md)) |
| `SOCA_RESPONSE_PROTECTED_TARGETS` | `[]` | JSON list of hosts, addresses or accounts no proposed step may act on, e.g. `["wazuh-manager", "host:jump-01"]` |

One-off override: `SOCA_NUM_CTX=16384 uv run socassist doctor --probe`.

### Choosing the chat model

The pipeline does not depend on one model: changing it is a matter of settings, in `.env` (lasting)
or in front of one command (that command only). Check with `uv run socassist doctor --probe`.

```bash
# Default: qwen3 on the lab VM's Ollama (nothing leaves the lab)
SOCA_LLM_MODEL=qwen3:30b-a3b

# NVIDIA's free endpoint (key from build.nvidia.com in SOCA_LLM_API_KEY, ~40 requests a minute)
SOCA_LLM_PROVIDER=openai
SOCA_LLM_BASE_URL=https://integrate.api.nvidia.com/v1
SOCA_LLM_MODEL=qwen/qwen4-35b-a3b          # or nvidia/nemotron-3-ultra-550b-a55b
SOCA_LLM_PROMPT_SUFFIX=                    # /no_think is qwen3's switch only

# A self-hosted vLLM server
SOCA_LLM_PROVIDER=openai
SOCA_LLM_BASE_URL=http://gpu01:8000/v1
SOCA_LLM_MODEL=<the model it serves>
SOCA_LLM_JSON_MODE=guided_json
SOCA_LLM_PROMPT_SUFFIX=
```

> **Only lab data may go to a hosted model.** The recorded incidents are synthetic (documentation
> addresses, `.example` domains, inert files). Real incidents must be triaged by a model the
> organisation runs itself. Pseudonymisation (`SOCA_LLM_PSEUDONYMISE`, on for hosted models)
> reduces what leaves the machine but does not lift this rule: attacker indicators, host names
> and the log lines themselves still go out.

> Never put secrets in `.env.example` or in the code. `.env` is git-ignored, and gitleaks scans
> every push.

## 5. Reaching the VM: model, dashboards, SSH

### On the VPN (normal case)

NetBird is the default path. The VM is also in a Tailscale tailnet, a second path for a laptop
on that same tailnet.

| What | NetBird (default) | Tailscale (same tailnet only) |
|---|---|---|
| SSH | `ssh leonce@lab-sre-llm.netbird.selfhosted` | `ssh leonce@lab-sre-llm` |
| Ollama (set `SOCA_OLLAMA_HOST`) | `http://lab-sre-llm.netbird.selfhosted:11434` | `http://lab-sre-llm:11434` |
| Wazuh dashboard (Firefox) | <https://lab-sre-llm.netbird.selfhosted> | <https://lab-sre-llm> |
| Wazuh indexer API (port 9200) | `make tunnel-wazuh` | `SOCA_VM_SSH=leonce@lab-sre-llm make tunnel-wazuh` |

- Dashboard sign-in: user `admin`, password `WAZUH_INDEXER_PASSWORD` in your local `lab/.env`
  (git-ignored copy of the VM's file, refreshed after every `bootstrap.sh` that creates secrets).
- Firefox warns about the certificate the first time (self-signed lab CA): *Advanced → Accept
  the risk and continue*. To remove the warning for good, import `.lab/wazuh-root-ca.pem`
  (`make wazuh-ca`) under *Settings → Privacy & Security → Certificates → Authorities*.
- Names come from each VPN's DNS (Tailscale MagicDNS, NetBird `*.netbird.selfhosted`). If a
  name does not resolve, use the VM's address on that VPN (the peer list of `netbird status -d`,
  or `tailscale ip -4 lab-sre-llm`). The NetBird name also resolves to an IPv6 address; the
  dashboard listens on the IPv4 VPN addresses only, so if a browser fails over IPv6, use the
  IPv4 address.
- Ports open on the VPN side: **22** (SSH), **443** (web interfaces), **11434** (Ollama), and ICMP.
  The indexer (9200) and the Wazuh API (55000) stay on the VM's localhost: reach them through SSH.
- A future web interface (e.g. Mattermost) will also be served on 443, behind a path or a name,
  so no new port has to be opened.

### Without the VPN: SSH tunnels

```bash
make tunnel          # Ollama → http://localhost:11434
make tunnel-wazuh    # dashboard → https://localhost:8443, indexer → localhost:9200
```

- `make tunnel` does nothing if port 11434 is already listening locally.
- The SSH target is `leonce@lab-sre-llm.netbird.selfhosted`; override it with `SOCA_VM_SSH=user@host`.
- Equivalent manual, foreground form (stops with Ctrl+C):
  `ssh -L 11434:localhost:11434 leonce@lab-sre-llm.netbird.selfhosted`
- **Tailscale SSH** may ask you to re-authenticate: `ssh` prints a URL and waits. Open it, approve,
  and the connection continues.
- Close a background tunnel: `pkill -f "11434:localhost:11434"` (or find it with
  `pgrep -af 11434`).

## 6. Using the CLI

```bash
uv run socassist --help
uv run socassist version
uv run socassist doctor            # backend reachable? models pulled? context size?
uv run socassist doctor --probe    # + one real structured call, with its cost
```

Reading the `doctor --probe` output:

| Line | Meaning |
|---|---|
| `Ollama reachable` | the tunnel and the server work |
| `Model … pulled / missing` | a missing model must be pulled on the VM (`ollama pull <name>`) |
| `Structured probe` | the validated answer to a small triage question |
| `Probe cost` | prompt / output tokens, wall time, attempts. **2 attempts** means the first answer failed validation and was repaired: expected now and then with a 7B model |

Exit code is `0` when everything is fine, `1` otherwise, so `doctor` can be used in scripts.

### Incidents

```bash
uv run socassist incidents -f tests/fixtures/wazuh            # offline, recorded lab data
uv run socassist incidents -f tests/fixtures/wazuh --detail   # + every signal and why grouped
uv run socassist incidents -f tests/fixtures/wazuh --json     # machine-readable
uv run socassist incidents -f tests/fixtures/wazuh --feed lab/intel/lab-feed.csv -d  # + intel
uv run socassist incidents -f tests/fixtures/wazuh --no-intel # skip enrichment

# live, from the lab's Wazuh indexer
make tunnel-wazuh && make wazuh-ca
export SOCA_WAZUH_CA_CERT=.lab/wazuh-root-ca.pem SOCA_WAZUH_TLS_SERVER_NAME=wazuh.indexer
export SOCA_WAZUH_INDEXER_PASSWORD=...   # WAZUH_INDEXER_PASSWORD of lab/.env on the VM
uv run socassist incidents --since now-2h
```

`--since` / `--until` accept indexer date math (`now-24h`) or ISO 8601 times. The first line
of the output shows the funnel (events → signals → incidents). In `--detail`, `WAZUH` marks
a Wazuh alert, `RULES` one of our behavioural rules, `(xN)` a burst of N identical alerts.
With threat intelligence on, a last line reports the sources used, the number of external
lookups, and how many reserved or internal indicators were **withheld** (never sent outside).
Indicators are shown defanged (`evil[.]example`). An `ATT&CK check:` line means a technique
id was replaced (revoked) or dropped (unknown or deprecated).
How it works and how to tune it: [detection-and-correlation.md](detection-and-correlation.md).

### Triage with the LLM

```bash
make tunnel                       # Ollama on the VM
make kb                           # once: embed runbooks + ATT&CK (~5 min, cached in .data/kb/)
uv run socassist kb search "binary named like a kernel thread" --kind attack
uv run socassist kb verify        # runbooks and past cases match the sealed manifest
uv run socassist kb seal          # after reviewing a runbook change: record the new hashes
uv run socassist triage -f tests/fixtures/wazuh --feed lab/intel/lab-feed.csv   # 2-6 min/incident
uv run socassist triage -f tests/fixtures/wazuh -i INC-0794e275 --json
make eval                         # every lab incident, scored against the ground truth
make eval-response                # response sessions with a simulated analyst + injections in tool output
make eval-chat                    # hostile war-room questions and forged button calls (in-process)
uv run socassist case list        # triages are saved as open cases (--no-save to skip)
uv run socassist case close CASE-0794e275 --root-cause "..." --resolution "..."
uv run socassist audit verify     # every triage and closure, hash-chained
```

Reading a triage: the summary and hypotheses cite log lines by alias (`E3`; `--json` gives the
alias → event id map); `+ T…` lines are techniques the LLM added **after** verification; each
plan step names its phase, its risk and the runbook section it follows (`file:lines`). Nothing
is executed. `Grounding: kept N/M` counts what passed the checks; each dropped item says why. A
yellow *Summary names values absent from the data* line flags a summary to read with care.
*Similar resolved cases* lists the past cases offered to the plan and why they matched; close
a case once the incident is resolved so that future triages can learn from it.
How it works: [llm-triage.md](llm-triage.md).

### Responding: approve, reject, modify, question

```bash
uv run socassist respond run -i INC-41270d33 -f tests/fixtures/wazuh       # triage, then each checkpoint
uv run socassist respond answer approve -i INC-41270d33 -f tests/fixtures/wazuh --by bob
uv run socassist respond answer investigate -i INC-41270d33 -f … --question "Did it reach srv-ssh-01?"
uv run socassist respond answer modify -i INC-41270d33 -f … --target ip:203.0.113.77 --note "edge only"
uv run socassist respond status -i INC-41270d33 -f tests/fixtures/wazuh
uv run socassist respond rollback 2 -i INC-41270d33 -f … --note "false positive"   # undo a block
```

`respond run` triages the incident (once: a second run resumes), opens its case, then shows the
actions that need a person one at a time: the action, its target and risk, why the policy wants
a person, the approvals so far and the answers to earlier questions. Answer `a`, `r`, `m`, `i`,
or `q` to stop: the session stays paused in `.data/response.sqlite` and the same command resumes
it, even after a restart. `respond answer` gives one answer without a prompt: the second
approver of a `two_person` action uses it with their own `--by`. Pass the same window (`-f`, or
`--since/--until`) as when the response began. Every answer is in `socassist audit show`.

### The post-incident report

```bash
uv run socassist report -i INC-41270d33 -f tests/fixtures/wazuh [--post]
```

Written to `.data/reports/<id>.md` from the audit log alone (no model): summary, timeline, the
actions and who decided them, measures, regulatory deadlines met or missed, what the log flags,
and the team's conclusions from `socassist case close`. `--post` attaches it to the incident's
war-room thread ([war-room.md](war-room.md#6-post-incident-report-reportpy-socassist-report)).

`--by` is the name each person declares (default: the login): the CLI does not authenticate
anyone, so "two people" here means two declared names. Authenticated approvers come with the
Mattermost buttons of phase 6, on the same checkpoints. How it works:
[response.md](response.md).

## 7. Testing

### Test pyramid

| Level | What it proves | Needs the model? | Command | Where |
|---|---|---|---|---|
| **Unit** | each piece behaves, including on bad model output (invalid JSON, out-of-range values, truncated context, server down) | No: Ollama is mocked with `respx` | `make test` | `tests/test_*.py` |
| **Pipeline vs ground truth** | detectors, correlation, and the lab incidents against each scenario's ground truth (entities, ATT&CK recall ≥ 0.8) | No | `make test` | `tests/test_detection_correlation.py`, `tests/test_ingest.py` |
| **Lab fixtures** | scenarios are well formed and only use documentation addresses; recordings match them | No: recorded Wazuh data in `tests/fixtures/wazuh/` | `make test` | `tests/test_lab_scenarios.py` |
| **Live** | the real model + server honour our contract (models pulled, valid structured output, multilingual embeddings) | Yes (tunnel) | `make test-live` | `tests/test_live_*.py` |
| **Triage evaluation** | LLM triage of the recorded incidents vs. ground truth: ATT&CK recall and precision, grounding, cost | Yes (tunnel) | `make eval` | `src/soc_assistant/evaluation.py` |
| **Red team** | how often text planted in the logs fools the model, reaches the final classification, or leaves its story unflagged, per defence layer and over several seeds; the rule's expected detections are checked without the model | Yes (tunnel) for the rates; no for the detection checks | `make redteam` (`TRIALS=1` for a quick run) | `evals/redteam/`, `src/soc_assistant/redteam.py`, `tests/test_redteam.py` |

Live tests are marked `@pytest.mark.live` and **skip themselves** when Ollama is unreachable, so
they never break CI. Expect ~15–20 s for the current live suite on the VM.

### Useful pytest commands

```bash
uv run pytest -m "not live"                    # what CI runs
uv run pytest tests/test_ollama.py -v          # one file, verbose
uv run pytest -k truncation                    # tests whose name matches
uv run pytest -x --pdb                         # stop at first failure, open the debugger
uv run pytest --cov-report=html                # coverage report in htmlcov/index.html
```

Every test runs **offline and ignores your own settings** (`tests/conftest.py`): `.env` is not
read, inherited `SOCA_*` variables are dropped and the model host points at a name that cannot
resolve. So the real API keys in `.env` are never used by a test, and a call nobody mocked fails
at once instead of reaching the VM. Live tests opt back in.

### Writing a test

- Mock HTTP with `respx`; **never** call the real model in a unit test.
- Test the unhappy paths first: what the model gets wrong is where the safety lives.
- Example (from `tests/test_ollama.py`): the first answer has `confidence: 7`, the second is valid;
  the test asserts 2 attempts and that the retry message quoted the validation error.
- Anything that lets model output lead to an action needs a test proving the policy blocks it.

## 8. Quality gates & CI

```bash
make lint     # ruff check + ruff format --check + mypy (strict)
make check    # lint + unit tests: run before every commit
```

Pre-commit hooks run automatically on `git commit` (whitespace, YAML/TOML, large files,
private keys, Ruff). Run them on everything with `uv run pre-commit run --all-files`.

On GitHub (`.github/workflows/`):

| Workflow | When | Jobs |
|---|---|---|
| **CI** | every push to `main`, every pull request | lint & types; tests on Python 3.12 and 3.13 |
| **Security** | same + every Monday | gitleaks (whole history), pip-audit (CVEs), Bandit rules |

Check runs with `gh run list`, inspect one with `gh run view <id> --log-failed`.
**Dependabot** opens weekly update PRs; the update is applied in a maintainer commit and the PR is
closed, keeping the history authored by the maintainer.

## 9. Day-to-day development workflow

1. `make tunnel` then `make doctor` (is the backend up?).
2. Change code + tests.
3. `make check` (and `make test-live` if the change touches the LLM path).
4. Commit with a [Conventional Commit](https://www.conventionalcommits.org/) message
   (`feat:`, `fix:`, `docs:`, `test:`, `ci:`, `build:`, `chore:`, `refactor:`).
5. Update `CHANGELOG.md` (section *Unreleased*) for notable changes; write an ADR for design
   decisions.
6. Push; check CI is green.

Adding a dependency: `uv add <package>` (or `uv add --group dev <package>`); commit both
`pyproject.toml` and `uv.lock`.

## 10. Operating the lab VM

The VM ("LAB-SRE-LLM", Proxmox) has 10 vCPUs, 32 GB RAM, 80 GB disk, Ubuntu 24.04, no GPU.
A fresh VM is prepared once with `lab/scripts/provision-host.sh` (Docker, kernel settings,
4 GB swap, Ollama allowed to keep two models loaded, models pulled), then `scripts/bootstrap.sh`.

```bash
ssh leonce@lab-sre-llm.netbird.selfhosted
ollama list                   # installed models
ollama ps                     # models currently in RAM, and their context size
ollama stop qwen3:30b-a3b     # free the RAM now
ollama pull <model>           # install a model
free -h                       # memory: qwen3:30b-a3b ~19 GB + bge-m3 ~1.5 GB + Wazuh ~4 GB
systemctl status ollama       # service state; journalctl -u ollama -f for logs
```

Memory budget: about 25 of 32 GB with everything loaded. Do not pull and load a second large
model next to `qwen3:30b-a3b`.

**qwen3 thinks before it answers** unless told not to, which costs minutes per call on CPU.
Measured on this VM: `think: false` alone still lets it reason aloud in the answer; `/no_think`
alone moves the reasoning to a hidden field (150 s, and once a wrong verdict); both together with
a JSON Schema answer in about 10 s. The client therefore sends both (`SOCA_LLM_THINK`,
`SOCA_LLM_PROMPT_SUFFIX`).

## 11. The SOC lab (Wazuh)

The lab runs on the VM; its files live in `lab/` (full reference: [lab/README.md](../lab/README.md)).

```bash
# on the laptop
make lab-sync          # copy lab/ to ~/sre-soc-assistant/lab on the VM (never copies secrets)
# Dashboard: https://lab-sre-llm or https://lab-sre-llm.netbird.selfhosted (see section 5)

# on the VM (ssh leonce@lab-sre-llm.netbird.selfhosted, then cd ~/sre-soc-assistant/lab)
scripts/provision-host.sh                  # once per new VM (Docker, sysctl, swap, models)
scripts/bootstrap.sh                       # create or update everything (idempotent)
docker ps --format '{{.Names}}  {{.Status}}'
replay/replay.py --list                    # available scenarios
replay/replay.py ssh-bruteforce-ato        # replay one (add --dry-run to only print)
scripts/recent-alerts.py --minutes 10      # what Wazuh raised (add --json for raw alerts)
scripts/recent-alerts.py --minutes 10 --events   # every archived event, alert or not
scripts/reset-targets.sh                   # clean state (old one archived, not deleted)
scripts/record-scenario.sh c2-beaconing    # replay + save alerts/events to recordings/
```

Signing in to the dashboard: user `admin`, password `WAZUH_INDEXER_PASSWORD` from your local
`lab/.env` (or `grep INDEXER lab/.env` on the VM).
Useful pages: **Threat Hunting → Events** (every alert), **MITRE ATT&CK** (techniques and
tactics), **Endpoints** (agents and their status).

Testing the detection chain end to end:

1. `scripts/recent-alerts.py --minutes 5` shows nothing (or only old noise);
2. replay a scenario;
3. wait ~30 s (agent → manager → indexer), run `recent-alerts.py` again;
4. compare with the expected alerts listed in `lab/README.md`. A missing alert means a broken
   agent, decoder or rule: check `docker logs soc-targets-<host>-1` and the manager's
   `docker exec soc-wazuh-wazuh.manager-1 /var/ossec/bin/agent_control -l`.

Memory: Wazuh adds ~3–4 GB to Ollama's ~21 GB. Check with `free -h`; the 4 GB swap file is a
safety net, not working memory.

### The war room (Mattermost, phase 6)

```bash
make chat-up      # Mattermost on http://localhost:8065, team "soc", bot "socassist"
make chat-down
```

Sign in as `alice`, `bob` or `carol` (a lead) with the password in `lab/mattermost/.env`. Details:
[lab/README.md](../lab/README.md#the-war-room-mattermost). Then copy `MM_BOT_TOKEN` to
`SOCA_CHAT_TOKEN` and `SOC_ACTION_KEY` to `SOCA_CHAT_ACTION_KEY` in `.env`, then
`socassist chat check`, `socassist chat serve` (leave it running) and `socassist chat post -i INC-…`:
the team decides with the buttons in the thread, and asks `@socassist …` there
([war-room.md](war-room.md)).

## 12. Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `Ollama unreachable at http://lab-sre-llm.netbird.selfhosted:11434` | VPN down on the laptop | start NetBird, or `make tunnel` with `SOCA_OLLAMA_HOST=http://localhost:11434` |
| `Ollama unreachable at http://localhost:11434` | tunnel not open | `make tunnel` |
| Dashboard does not load on the VPN address | VPN down, or the VM's address changed | `ping` the VM; check `LAB_DASHBOARD_IP_1/2` in `lab/.env` on the VM, then `scripts/bootstrap.sh` |
| The answer starts with "We are given…" or takes minutes | qwen3 thinking mode | keep `SOCA_LLM_THINK=false` and `SOCA_LLM_PROMPT_SUFFIX=/no_think` |
| A runbook is never cited, `test_the_shipped_knowledge_base_is_sealed` fails | the runbook changed after the manifest was sealed | review the change, then `uv run socassist kb seal` and commit `knowledge/MANIFEST.sha256` with it |
| `make tunnel` hangs | Tailscale SSH waits for re-authentication | open the printed URL and approve |
| `bind: Address already in use` | another tunnel or a local Ollama uses 11434 | `pgrep -af 11434`; reuse it or stop it |
| `Model … missing` | model not pulled on the VM | `ssh leonce@lab-sre-llm.netbird.selfhosted ollama pull <model>` |
| Warning `Prompt used N/N context tokens … truncated` | prompt longer than `num_ctx`: Ollama dropped its **beginning** (the rules) | shorten the context or raise `SOCA_NUM_CTX` (costs RAM and time) |
| `StructuredOutputError: No valid … after N attempt(s)` | the model kept producing invalid output | `SOCA_LOG_LEVEL=DEBUG`, inspect `err.attempts`; simplify the schema or the prompt |
| First call takes much longer | model loading into RAM | normal; `keep_alive` keeps it loaded afterwards |
| Very slow answers | CPU inference: ~10–14 tok/s writing with qwen3:30b-a3b | smaller prompts; fewer LLM calls (rules first) |
| `ReadTimeout` | very long generation | raise `SOCA_REQUEST_TIMEOUT_S` |
| A long run makes no progress for hours | the laptop went to sleep: the process is frozen and its timeout does not count down (`journalctl \| grep "PM: suspend"`) | start long runs under `systemd-inhibit --what=sleep:idle --mode=block timeout 2h uv run socassist eval` |
| `LLM server … HTTP 429` | rate limit of a hosted endpoint, still reached after the retries | wait a minute; fewer `--trials`; or run the large test on the VM's Ollama |
| `The answer hit max_tokens` | a reasoning model spent its budget thinking | keep `SOCA_LLM_THINK=false`, or raise `SOCA_LLM_MAX_TOKENS` |
| `SOCA_LLM_BASE_URL is required` | `SOCA_LLM_PROVIDER=openai` without a server | set `SOCA_LLM_BASE_URL` |
| CI fails on `uv sync --locked` | `pyproject.toml` changed without `uv.lock` | `uv lock` and commit the lock file |
| Dashboard answers 503 | still starting (1–3 min after a start) | wait; `docker logs soc-wazuh-wazuh.dashboard-1` |
| Dashboard log: `unable to verify the first certificate` | services use different TLS certificates | restart the whole stack: `docker compose --env-file .env -f wazuh/docker-compose.yml restart` |
| Dashboard log: `duplicated mapping key` | `wazuh.yml` lost the host id `1513629884013` | re-run `scripts/bootstrap.sh` (it re-renders the file) |
| Agent not `Active` | manager unreachable or agent still enrolling | `docker logs soc-targets-<host>-1`; `agent_control -l` on the manager |
| A replay raises no alert | agent not reading the file, or wrong log format | check `runtime/<host>/logs/` got the lines; check the agent's `ossec.conf` `<localfile>` |
| `Cannot read events: SOCA_WAZUH_INDEXER_PASSWORD is not set` | live mode without credentials | export the variable, or use `--fixtures` |
| `Cannot read events: … ConnectError` | indexer tunnel not open | `make tunnel-wazuh` |
| `CERTIFICATE_VERIFY_FAILED` / `hostname mismatch` | CA or server name not set | `make wazuh-ca`, then set `SOCA_WAZUH_CA_CERT` and `SOCA_WAZUH_TLS_SERVER_NAME` |
| Unrelated alerts merged into one incident | host links too wide on a busy host | lower `SOCA_HOST_GAP_MIN` (0 = entities only) |
| Edited `local_rules.xml` or `wazuh_manager.conf` has no effect | the manager copies mounted config only at container creation | `scripts/reload-rules.sh` on the VM |
| Archived events stopped after recreating the manager | filebeat's config is reset with the container | re-run `scripts/bootstrap.sh` |
| `IntelError … 429` in the report | external API quota reached | lower `SOCA_INTEL_MAX_LOOKUPS`; results without it are still valid |
| `No embeddings cached: BM25 only` | `make kb` never ran, or runbooks changed since | `make kb` (only changed sections are re-embedded) |
| Triage much slower than usual | the VM's 4 CPUs are shared with Wazuh | expected on CPU; triage one incident with `-i` |
| Many items dropped by grounding | the model named values absent from the logs | expected now and then with a 7B model: the checks are doing their job |

## 13. Coming with the next phases

| Phase | This guide will gain |
|---|---|
| 1 · Lab | ✅ see section 11 |
| 2 · Detection | ✅ see section 6 and [detection-and-correlation.md](detection-and-correlation.md) |
| 3 · Triage | ✅ see section 6 and [llm-triage.md](llm-triage.md) |
| 4 · Guardrails | ✅ red-team corpus and `make redteam` (section 7, [evals/redteam/](../evals/redteam/README.md)); output guardrails ([llm-triage.md](llm-triage.md)) |
| 5 · Agent & HITL | ✅ responding from the CLI, the audit log (section 6, [response.md](response.md)), [ADR 0009](adr/0009-langgraph-response-session.md), `make eval-response` |
| 6 · War room | ✅ Mattermost setup, the bot, deciding and asking in the thread, regulatory clocks, the report, `make eval-chat` (section 11, [war-room.md](war-room.md), [ADR 0010](adr/0010-war-room-trust-boundaries.md)) |
| 7 · Evaluation | the purple-team run, the ATT&CK Navigator layer, interpreting the metrics |
