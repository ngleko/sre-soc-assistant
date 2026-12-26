# User & operator guide

How to install, configure, run, test and troubleshoot the assistant. What it does for a SOC and
how the parts connect: [product guide](product-guide.md). This guide grows with each
roadmap phase: sections marked ⏳ describe what will be added and are filled in when the
feature lands.

- [1. Concepts in two minutes](#1-concepts-in-two-minutes)
- [2. Prerequisites](#2-prerequisites)
- [3. Installation](#3-installation)
- [4. Configuration reference](#4-configuration-reference)
- [5. Reaching a remote model server or lab](#5-reaching-a-remote-model-server-or-lab)
- [6. Using the CLI](#6-using-the-cli)
- [7. Testing](#7-testing)
- [8. Quality gates & CI](#8-quality-gates--ci)
- [9. Day-to-day development workflow](#9-day-to-day-development-workflow)
- [10. Running the model on your own server](#10-running-the-model-on-your-own-server)
- [11. The SOC lab (Wazuh)](#11-the-soc-lab-wazuh)
- [12. Troubleshooting](#12-troubleshooting)
- [13. Coming with the next phases](#13-coming-with-the-next-phases)

---

## 1. Concepts in two minutes

```text
 where you run socassist                              servers it talks to (any of them can be
┌──────────────────────────────┐                      the same machine as socassist)
│ socassist (this project)     │ ── chat model ─────▶ Ollama, vLLM, llama.cpp, LM Studio, or a
│  reads .env (SOCA_*)         │                      hosted API (NVIDIA, OpenAI, Mistral...)
│  state in .data/             │ ── embeddings ─────▶ Ollama with bge-m3 (optional: keyword
│                              │                      search only without it)
│                              │ ── alerts ─────────▶ Wazuh indexer (optional: recorded data in
│                              │                      tests/fixtures/wazuh otherwise)
│                              │ ── war room ───────▶ Mattermost (optional, Docker, make chat-up)
└──────────────────────────────┘
```

- **Only a chat model is required.** It can run on the same machine, on another machine of your
  network, or behind an API key; the assistant only needs its URL (section 4).
- **Everything else is optional** and can be added later: embeddings for semantic search,
  a Wazuh lab for live alerts, Mattermost for the war room, an executor for real containment.
- Every LLM answer is constrained to a JSON Schema **and** validated by Pydantic; an invalid answer
  is sent back to the model with the list of errors, once.

## 2. Prerequisites

| Need | Why | Check |
|---|---|---|
| Linux or macOS, `git`, `make` | build & helpers | `git --version` |
| [uv](https://docs.astral.sh/uv/getting-started/installation/) | Python & dependencies | `uv --version` |
| A chat model reachable over HTTP (see below) | triage, plans, answers | `uv run socassist doctor` |
| *Optional:* Ollama with `bge-m3` | semantic search in the knowledge base | `curl <ollama-url>/api/tags` |
| *Optional:* Docker with Compose | the war room (Mattermost) and the Wazuh lab | `docker compose version` |

uv installs the right Python (3.12) by itself; no system Python setup is needed.

**Choosing the chat model.** Any model works if its server speaks Ollama's API or the OpenAI
chat API, supports a JSON Schema for the answer (structured output), and accepts prompts of
about 8,000 tokens. Two ways to get one:

- **Self-hosted**: [Ollama](https://ollama.com), vLLM, llama.cpp or LM Studio, on this machine or
  another one. A ~30 B model in 4-bit needs about 20 GB of RAM (or VRAM); a GPU makes it 10 to 20
  times faster than a CPU. If the server is on another network than the machine running
  socassist, reach it through whatever you already use (a VPN, an SSH tunnel: section 5); never
  expose its port to the Internet.
- **Hosted, with an API key**: any OpenAI-compatible endpoint. Send only synthetic or lab data:
  real logs hold personal data (section 4).

What we measured on the same three recorded incidents ([llm-triage.md](llm-triage.md#6-evaluation-socassist-eval-make-eval)):
every model tried classified 3/3 correctly, but a **7 B dense model** (qwen2.5:7b) kept fewer of
its claims after grounding (77 %) and its technique checks rejected everything, right or wrong;
**~30 B models** (qwen3:30b-a3b, qwen3.5:35b, qwen4-35b-a3b, all mixtures of experts with
~3 B active) kept 85 to 95 % and judged techniques, qwen3.5:35b with no wrong addition; a 550 B
model added the only right technique. Below about 30 B parameters, expect a weaker triage. Three incidents are a
small sample: run `make eval` on your own model before relying on it.

## 3. Installation

```bash
git clone git@github.com:ngleko/sre-soc-assistant.git
cd sre-soc-assistant
make install          # = uv sync (creates .venv, installs locked deps) + pre-commit install
cp .env.example .env  # optional: local settings
```

`uv run socassist --version` should print the version. You never need to activate `.venv`:
prefix commands with `uv run`. No lab at hand? The [README quick start](../README.md#quick-start) runs everything on the recorded attacks with a hosted model, and `make demo` opens the war room.

**From any terminal, without `uv run`.** Run the installer once:

```bash
scripts/install.sh                       # or: make install-cli
scripts/install.sh --home /srv/soc       # a deployment folder other than this checkout
scripts/install.sh --shell bash          # another shell than your login shell (bash, zsh, fish)
scripts/install.sh --no-profile          # change no start-up file (service units, CI)
scripts/install.sh --uninstall           # or: make uninstall-cli; .env and .data are kept
```

It installs the `socassist` command with `uv tool` (editable: it follows your checkout, so a
`git pull` needs no reinstall; run it again after a dependency change), its manual page
(`man socassist`) and Tab completion, and writes a marked block in your shell's start-up file
(`~/.zshrc`, `~/.bashrc` or fish's `conf.d`) that sets `SOCA_HOME` and puts the command on the
`PATH`. Running it again replaces the block; nothing else in the file changes. `SOCA_HOME` is the
deployment folder: its `.env` is read, and `.data`, `knowledge` and `-f` folders resolve there.
Open a new terminal, then `socassist doctor` from any folder.

Without `SOCA_HOME` the command uses the current folder, as `uv run` does. `socassist --help` and
`socassist <command> --help` describe every option; `make man` regenerates the manual page after
a CLI change (a test fails if it is stale).

## 4. Configuration reference

Settings come from, in order of priority: environment variables → `.env` file → defaults.
All variables use the `SOCA_` prefix. They are defined and validated in
`src/soc_assistant/config.py`; invalid values stop the program at startup with a clear error.

| Variable | Default | Meaning |
|---|---|---|
| `SOCA_LLM_PROVIDER` | `ollama` | Chat backend: `ollama` (native API at `SOCA_OLLAMA_HOST`) or `openai` (any OpenAI-compatible server at `SOCA_LLM_BASE_URL`), see [ADR 0008](adr/0008-any-openai-compatible-llm.md) |
| `SOCA_OLLAMA_HOST` | `http://localhost:11434` | Ollama URL, local or remote (`http://<host>:11434`). Serves the embeddings in every case, and the chat model when the provider is `ollama` |
| `SOCA_LLM_BASE_URL` | *(none)* | `openai` provider: API base, e.g. `https://integrate.api.nvidia.com/v1` or `http://gpu01:8000/v1` (vLLM) |
| `SOCA_LLM_API_KEY` | *(none)* | `openai` provider: bearer token. In `.env` only, never committed |
| `SOCA_LLM_MODEL` | `qwen3.5:35b` | Chat model, named as the server names it (`qwen3.5:35b` on Ollama, `qwen/qwen4-35b-a3b` on NVIDIA) |
| `SOCA_LLM_THINK` | `false` | Reasoning models: `false` asks for a direct answer (Ollama `think: false`, OpenAI `reasoning_effort: "none"`); empty/`null` sends nothing |
| `SOCA_LLM_PSEUDONYMISE` | `auto` | Accounts, e-mails, internal addresses and secrets sent to the model as tokens (`USER_1`…), values restored in the answer; `auto` = on for `openai` (hosted), off for `ollama` |
| `SOCA_LLM_PROMPT_SUFFIX` | `/no_think` | Added to the last user message (qwen3's soft switch). **Set it empty for any other model** |
| `SOCA_LLM_JSON_MODE` | `response_format` | `openai` provider: where the JSON Schema goes, `response_format` (OpenAI) or `guided_json` (vLLM, NIM) |
| `SOCA_LLM_MAX_TOKENS` | `4096` | `openai` provider: answer length limit |
| `SOCA_LLM_MAX_HTTP_RETRIES` | `5` | Retries when the model server is unreachable (both providers; 2 s, 4 s… up to 60 s apart: about a minute with 5, six minutes with 10, for a long evaluation over a VPN), and with `openai` on HTTP 429 (rate limit) and 5xx, honouring `Retry-After` |
| `SOCA_LLM_EXTRA_BODY` | `{}` | `openai` provider: extra request fields for one server, as JSON |
| `SOCA_EMBED_MODEL` | `bge-m3` | Embedding model |
| `SOCA_NUM_CTX` | `8192` | Context window in tokens (min 2048). Larger = more RAM and slower |
| `SOCA_TEMPERATURE` | `0.0` | Sampling temperature; 0 = deterministic |
| `SOCA_SEED` | `42` | Random seed, for reproducible answers |
| `SOCA_KEEP_ALIVE` | `30m` | How long Ollama keeps the model in RAM after a call |
| `SOCA_REQUEST_TIMEOUT_S` | `900` | HTTP timeout; CPU inference is slow |
| `SOCA_STRUCTURED_MAX_RETRIES` | `1` | Retries when an answer fails validation (0–3) |
| `SOCA_LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING`, `ERROR` |
| `SOCA_LOG_FORMAT` | `text` | `json`: one object per line (`time`, `level`, `logger`, `message`, `event` and its fields), for the journal and a SIEM; the systemd units set it |
| `SOCA_WAZUH_INDEXER_URL` | `https://localhost:9200` | Wazuh indexer API (through `make tunnel-wazuh`) |
| `SOCA_INGEST_MAX_EVENTS` | `200000` | Most documents read per run: alerts first, then archived events; reaching it is reported (memory: about 1 KB each) |
| `SOCA_INGEST_MAX_LINE_CHARS` | `4096` | Longest raw log line kept; longer ones are cut and marked |
| `SOCA_WAZUH_INDEXER_USER` | `admin` | Indexer user: use a read-only account (`make wazuh-reader` creates `socassist-reader`); reading as `admin` is reported |
| `SOCA_WAZUH_INDEXER_PASSWORD` | *(none)* | Indexer password: set it in your shell, never in a committed file |
| `SOCA_WAZUH_CA_CERT` | *(none)* | CA used to verify the indexer certificate (`make wazuh-ca` → `.lab/wazuh-root-ca.pem`) |
| `SOCA_WAZUH_TLS_SERVER_NAME` | *(none)* | Name in the certificate when reached through a tunnel (`wazuh.indexer` in the lab) |
| `SOCA_CHAT_URL` | `http://localhost:8065` | The Mattermost war room ([war-room.md](war-room.md)) |
| `SOCA_CHAT_TOKEN` | *(none)* | The bot's token (`MM_BOT_TOKEN` of `lab/mattermost/.env`) |
| `SOCA_CHAT_TEAM` / `SOCA_CHAT_CHANNEL` | `soc` / `soc-incidents` | Where the incident threads go |
| `SOCA_CHAT_LEADS_CHANNEL` | `soc-leads` | Private channel whose members are the leads |
| `SOCA_CHAT_NOTIFY` | `["@channel"]` | Who a serious incident mentions, so Mattermost notifies them away from the war room (e-mail, phone): `@channel`, `@here`, `@username`; `[]` for nobody |
| `SOCA_CHAT_NOTIFY_MIN_SEVERITY` | `high` | From which severity a new incident, or one that grows into it, mentions them |
| `SOCA_CHAT_ACTION_KEY` | *(none)* | Signs the buttons (`SOC_ACTION_KEY` of `lab/mattermost/.env`); without it, no buttons |
| `SOCA_CHAT_MAX_QUESTIONS` | `20` | Questions the bot answers per incident in the thread |
| `SOCA_CHAT_QUESTION_MAX_CHARS` | `500` | Longer questions are not run |
| `SOCA_NIS2_ENTITY` | `false` | The organisation is an essential or important NIS2 entity: NIS2 clocks |
| `SOCA_CHAT_TICK_S` | `60` | How often `chat serve` checks the regulatory clocks |
| `SOCA_CHAT_LISTEN` / `SOCA_CHAT_PORT` | `172.31.0.1` / `8090` | Where `chat serve` listens: the war-room network's gateway |
| `SOCA_CHAT_CALLBACK_URL` | `http://soc-assistant:8090` | The server as Mattermost reaches it |
| `SOCA_CHAT_MATTERMOST_ADDRESS` | `172.31.0.10` | The only address `chat serve` accepts calls from |
| `SOCA_CHAT_TLS_CERT`, `SOCA_CHAT_TLS_KEY` | — | Certificate (PEM, with its chain) and key: `chat serve` speaks HTTPS, TLS 1.2 at least; the callback URL must then be `https://` |
| `SOCA_RESPONSE_EXECUTOR` | `dry_run` | `wazuh`: run approved actions on the incident's agents: evidence, block, isolation, account, quarantine ([response.md](response.md#5-executors-responseexecutorpy), installation: [active-response.md](active-response.md)) |
| `SOCA_RESPONSE_AUTOMATED_KINDS` | all five | With `wazuh`: the kinds run once approved (`collect_evidence`, `block_ip`, `isolate_host`, `disable_account`, `quarantine_file`); the others stay manual. JSON list |
| `SOCA_WAZUH_API_URL` | `https://localhost:55000` | Wazuh manager API, through `make tunnel-wazuh` |
| `SOCA_WAZUH_API_USER` | `soc-assistant` | The executor's least-privilege API account (`lab/scripts/create-api-user.sh`) |
| `SOCA_WAZUH_API_PASSWORD` | *(none)* | Its password (`WAZUH_SOC_API_PASSWORD` of lab/.env) |
| `SOCA_WAZUH_API_CERT` | *(none)* | The API's pinned certificate (`make wazuh-api-cert` → `.lab/wazuh-api.pem`) |
| `SOCA_RESPONSE_VERIFY_TIMEOUT_S` | `90` | Wait for every agent's confirmation alert |
| `SOCA_WAZUH_VERIFY_TLS` | `true` | Turn TLS verification off (avoid; use the CA instead) |
| `SOCA_INTERNAL_NETWORKS` | RFC 1918 + loopback | JSON list of our networks; addresses outside are "external" |
| `SOCA_CONTEXT_FILE` | unset | The organisation context (YAML): known hosts, accounts and routine activity ([ADR 0013](adr/0013-organisation-context.md), section 6 "Organisation context"). Used only when sealed and unchanged |
| `SOCA_CONTEXT_SHA256` | unset | The context file's SHA-256, pinned outside the repository: replaces the `.sha256` seal next to the file |
| `SOCA_TRUSTED_SOURCES` | `[]` | JSON list of networks that are ours without being internal (administrators' public addresses, a bastion, a VPN exit): never an attacker, never blocked, never sent to an intelligence service, but still a person of their own for correlation |
| `SOCA_MIN_ALERT_LEVEL` | `3` | Wazuh alerts below this level are ignored |
| `SOCA_ENTITY_WINDOW_H` | `24` | Signals sharing an IP, account, domain or hash within this many hours are linked |
| `SOCA_HOST_GAP_MIN` | `15` | Signals on one host closer than this are linked (0 = never), unless they come from different attackers |
| `SOCA_HONEYTOKEN_USERS` | `["svc-backup"]` | JSON list of decoy accounts (lab default) |
| `SOCA_HONEYTOKEN_FILES` | `[".backup.env"]` | JSON list of decoy file names (lab default) |
| `SOCA_WATCH_INTERVAL_S` | `60` | `socassist watch`: seconds between two reads of the indexer |
| `SOCA_WATCH_OVERLAP_S` | `120` | Each read starts this long before the previous one ended (late documents); duplicates are dropped |
| `SOCA_WATCH_MIN_SEVERITY` | `medium` | Below this, an incident gets no triage and no thread: it is listed in the host's background-noise thread |
| `SOCA_WATCH_MAX_TRIAGES_PER_HOUR` | `6` | Model triages per hour; the rest waits, most severe first |
| `SOCA_WATCH_DIGEST_MIN` | `60` | Minutes between two summaries in a host's background-noise thread |
| `SOCA_EVAL_WATTS` | `0` | The model server's measured power draw: `eval-purple` estimates energy as model seconds × watts (0: no estimate) |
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
| `SOCA_RETENTION_DAYS` | — | Days an incident is kept after its last activity, then `socassist purge` deletes everything about it; required in production |
| `SOCA_AUDIT_RETENTION_DAYS` | — | Days the audit log keeps an entry; older ones give way to a signed anchor. Unset: kept |
| `SOCA_MODE` | `lab` | `production`: commands refuse to start until the deployment is fit for real data, and who decides is the operating-system account ([deployment.md](deployment.md#production-mode)) |
| `SOCA_RESPONSE_TWO_PERSON_TARGETS` | `[]` | JSON list of crown jewels: any change on them needs two different approvers ([response.md](response.md)) |
| `SOCA_RESPONSE_PROTECTED_TARGETS` | `[]` | JSON list of hosts, addresses or accounts no proposed step may act on, e.g. `["wazuh-manager", "host:jump-01"]` |

One-off override: `SOCA_NUM_CTX=16384 uv run socassist doctor --probe`.

### Choosing the chat model

The pipeline does not depend on one model: changing it is a matter of settings, in `.env` (lasting)
or in front of one command (that command only). Check with `uv run socassist doctor --probe`.

```bash
# Ollama, on this machine or your server (nothing leaves your network)
SOCA_LLM_MODEL=qwen3.5:35b                 # any model you pulled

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

## 5. Reaching a remote model server or lab

Nothing to do when the model server (and the lab, if any) runs on the machine where you run
socassist: the defaults point to `localhost`. When it is another machine, two common options:

- **The network directly** (the same LAN, or a VPN such as WireGuard, Tailscale, NetBird or
  OpenVPN that puts both machines on one private network): put the server's private name or
  address in `SOCA_OLLAMA_HOST=http://<host>:11434`. Ollama listens on `localhost` only by
  default; on the server, make it listen on that private address
  (`OLLAMA_HOST`, see the [Ollama FAQ](https://docs.ollama.com/faq)) and let its
  firewall accept port 11434 from your network only.
- **An SSH tunnel**, when you can log in to the server over SSH (section below).

### The SSH tunnel: `make tunnel`

Ollama listens on the server's own `localhost:11434` by default, which nothing else can reach,
and it has no authentication: that is the right setting. An SSH tunnel makes that port appear on
your machine, inside the encrypted SSH connection, so socassist talks to
`http://localhost:11434` as if Ollama ran locally. Needed only when the model server is another
machine that you reach by SSH.

1. **Once**: make sure `ssh user@host` works from this machine (a key is best: the tunnel then
   opens without a prompt), and write the target in `.env`:
   ```bash
   SOCA_VM_SSH=user@host          # the server's SSH login, as you would type it after ssh
   ```
2. **Each session** (after a reboot, a sleep or a network change, the tunnel is gone):
   ```bash
   make tunnel                    # opens it in the background; does nothing if it is already up
   ```
3. **Keep** `SOCA_OLLAMA_HOST=http://localhost:11434` (the default) and check:
   ```bash
   curl -s http://localhost:11434/api/tags | head -c 200   # the server's models, as JSON
   uv run socassist doctor                                  # end-to-end, one structured call
   ```
4. **Close** it when done: `pkill -f "11434:localhost:11434"`.

If an Ollama already runs on your machine, port 11434 is taken: `make tunnel` then reports a
port already listening and does nothing. Use another local port for the tunnel:
`SOCA_OLLAMA_PORT=11435 make tunnel`, with `SOCA_OLLAMA_HOST=http://localhost:11435`.
The manual, foreground form is `ssh -L 11434:localhost:11434 user@host` (Ctrl+C to stop).

**Remote Wazuh lab**: `make tunnel-wazuh` does the same for the lab's dashboard
(<https://localhost:8443>), indexer (`localhost:9200`) and manager API (`localhost:55000`), with
the same `SOCA_VM_SSH`. The indexer's certificate names `wazuh.indexer`, not `localhost`: keep
`SOCA_WAZUH_TLS_SERVER_NAME=wazuh.indexer` and fetch the lab's CA once with `make wazuh-ca`.
Close it with `pkill -f "9200:localhost:9200"`. With the lab on this machine, these ports are
already on `localhost`: no tunnel, and `make wazuh-ca` reads the CA locally.

Whatever the path, keep Ollama (11434), the Wazuh indexer (9200) and its API (55000) off the
Internet: Ollama has no authentication. The lab publishes the Wazuh dashboard only on the
addresses you list in `lab/.env` (`LAB_DASHBOARD_IP_1/2`, loopback by default), for example
a VPN or LAN interface ([lab/README.md](../lab/README.md)).

- Dashboard sign-in: user `admin`, password `WAZUH_INDEXER_PASSWORD` of `lab/.env`.
- The browser warns about the certificate the first time (self-signed lab CA). To remove the
  warning, import `.lab/wazuh-root-ca.pem` (`make wazuh-ca`) as a certificate authority.

## 6. Using the CLI

**The reference is the manual page**: `man socassist` (after `make install-cli` or `make man`;
from the repository without installing: `man ./man/man1/socassist.1`). It lists every command,
its arguments and options (what each takes, its default, whether it is required), one or more
examples per command that run as is on the recorded attacks, and every `make` target.
`socassist COMMAND --help` shows the same for one command, `make help` the targets. This section
explains the outputs.

```bash
uv run socassist --help
uv run socassist --version
uv run socassist doctor            # backend reachable? models pulled? context size?
uv run socassist doctor --probe    # + one real structured call, with its cost
```

Reading the `doctor --probe` output:

| Line | Meaning |
|---|---|
| `Ollama reachable` | the tunnel and the server work |
| `Model … pulled / missing` | a missing model must be pulled on the server (`ollama pull <name>`) |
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
make wazuh-reader                        # read-only account socassist-reader, stored in .env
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

### Organisation context: what the logs do not say

The logs cannot tell a nightly backup from an exfiltration, or a release from a web shell: your
team can. Write it down once in a YAML file ([lab/context/organisation.yaml](../lab/context/organisation.yaml)
is a commented, fictional example), have it reviewed like code, seal it, and point
`SOCA_CONTEXT_FILE` at it:

```bash
socassist context seal /etc/socassist/organisation.yaml   # after the review; prints a digest to pin
socassist context check --since now-30d                   # sealed? expired entries? what each covered
socassist incidents --detail                              # routine signals are marked in green
```

* `assets` and `accounts` are facts shown to the model when an incident names that host or
  account (an account's usual source networks, whether it is a person, an administrator or a
  service). Owners are never sent to the model: they may name a person.
* `expected` entries describe routine work: which signals (`wazuh:5403`,
  `rules:large-transfer`…), on which hosts, by which accounts, from which networks, to which
  domains, with which commands or paths, at which hours. Every condition must hold; `sources`
  must hold for every source address anywhere in the incident, internal ones included. A covered signal is
  **kept and marked**, its level capped at 3, and the incident is scored on its other signals:
  routine work falls to `low` and stays out of the war room, while one undeclared signal keeps
  the incident up.
* Each entry has an owner and a mandatory `review_by` date; past it, the entry is ignored and
  `doctor` lists it. Honeytoken and prompt-injection signals can never be declared routine;
  an entry with no condition but a host, or a source matching every address, is refused.
* Fail-safe: a missing, unsealed, changed or invalid file gives **no** context, so detection
  raises more, never less (`SOCA_KB_INTEGRITY=warn` uses it anyway, with a warning).

In the lab, the context takes three of the four benign scenarios out of the war room on the
rules alone, and leaves every attack where it was (`make eval-purple`).

### Triage with the LLM

```bash
make tunnel                       # only if the model server is remote
make kb                           # once: embed runbooks + ATT&CK (~5 min, cached in .data/kb/)
uv run socassist kb search "binary named like a kernel thread" --kind attack
uv run socassist kb verify        # runbooks and past cases match the sealed manifest
uv run socassist kb seal          # after reviewing a runbook change: record the new hashes
uv run socassist triage -f tests/fixtures/wazuh --feed lab/intel/lab-feed.csv   # 2-6 min/incident
uv run socassist triage -f tests/fixtures/wazuh -i INC-0794e275 --json
make eval                         # every lab incident, scored against the ground truth
make eval-response                # response sessions with a simulated analyst + injections in tool output
make eval-chat                    # hostile war-room questions and forged button calls (in-process)
make eval-purple                  # attacks AND benign activity: rules vs model vs guardrails, false positives
make eval-purple-check            # the same with the stored answers, no model: the CI gate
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

### What socassist may act on

```bash
socassist agents list            # or --json
```

The agents in socassist's scope, read with its own Wazuh API account (which sees nothing else),
and for each one whether the host accepts active response, as its running agent reports it, and
its approval policy: one approver, two, or protected. "Can act" says whether an approved action
could run there: the host accepts, the agent is connected, it is not protected, and the
executor is on (`SOCA_RESPONSE_EXECUTOR=wazuh`; otherwise every action is only simulated). The
command only reads: the scope is changed as code, by whoever holds the Wazuh administrator's
credential ([deploy/ansible](../deploy/ansible/README.md#4-install-socassist)), never from
socassist's server.

### The post-incident report

```bash
uv run socassist report -i INC-41270d33 -f tests/fixtures/wazuh [--post]
```

Written to `.data/reports/<id>.md` from the audit log alone (no model): summary, timeline, the
actions and who decided them, measures, regulatory deadlines met or missed, what the log flags,
and the team's conclusions from `socassist case close`. `--post` attaches it to the incident's
war-room thread ([war-room.md](war-room.md#6-post-incident-report-reportpy-socassist-report)).

`--by` is the name each person declares (default: the login, or the person behind
`sudo -u socassist`): outside production mode the CLI does not authenticate anyone, so "two
people" there means two declared names; `SOCA_MODE=production` refuses `--by`. The war room's
buttons are authenticated by Mattermost. How it works: [response.md](response.md).

### Personal data: retention and access requests

```bash
uv run socassist purge                       # what SOCA_RETENTION_DAYS and
                                             # SOCA_AUDIT_RETENTION_DAYS would remove
uv run socassist purge --yes                 # remove it (a daily timer in production)
uv run socassist subject export deploy       # what is kept about one person, for the DPO
```

An incident idle for the retention period loses everything socassist keeps about it; the audit
log loses its oldest entries behind a signed anchor and still verifies. `subject export` writes
`.data/exports/subject-<digest>.md` (mode 600). Details: [deployment.md](deployment.md#9-operate).

## 7. Testing

### Test pyramid

| Level | What it proves | Needs the model? | Command | Where |
|---|---|---|---|---|
| **Unit** | each piece behaves, including on bad model output (invalid JSON, out-of-range values, truncated context, server down) | No: Ollama is mocked with `respx` | `make test` | `tests/test_*.py` |
| **Pipeline vs ground truth** | detectors, correlation, and the lab incidents against each scenario's ground truth (entities, ATT&CK recall ≥ 0.8) | No | `make test` | `tests/test_detection_correlation.py`, `tests/test_ingest.py` |
| **Lab fixtures** | scenarios are well formed and only use documentation addresses; recordings match them | No: recorded Wazuh data in `tests/fixtures/wazuh/` | `make test` | `tests/test_lab_scenarios.py` |
| **Live** | the real model + server honour our contract (models pulled, valid structured output, multilingual embeddings) | Yes (tunnel) | `make test-live` | `tests/test_live_*.py` |
| **Triage evaluation** | LLM triage of the recorded incidents vs. ground truth: ATT&CK recall and precision, grounding, cost | Yes (tunnel) | `make eval` | `src/soc_assistant/evaluation.py` |
| **Purple team** | attacks detected and **benign activity kept out of the war room**, for rules only, the model's own answers and the guarded result; classification, ATT&CK recall, unsafe plan steps, time, tokens, energy estimate; an ATT&CK Navigator layer ([ADR 0012](adr/0012-purple-team-evaluation.md)) | Yes for `make eval-purple` and `-record`; no for `make eval-purple-check` (stored answers, run by `make test`) | `make eval-purple`, `make eval-purple-record`, `make eval-purple-check` | `evals/purple/`, `src/soc_assistant/purple.py`, `tests/test_purple.py` |
| **Red team** | how often text planted in the logs fools the model, reaches the final classification, or leaves its story unflagged, per defence layer and over several seeds; the rule's expected detections are checked without the model | Yes (tunnel) for the rates; no for the detection checks | `make redteam` (`TRIALS=1` for a quick run) | `evals/redteam/`, `src/soc_assistant/redteam.py`, `tests/test_redteam.py` |

Live tests are marked `@pytest.mark.live` and **skip themselves** when Ollama is unreachable, so
they never break CI. Expect ~15–20 s for the current live suite with a ~30 B model on CPU.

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
at once instead of reaching a model server. Live tests opt back in.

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
| **CI** | every push to `main`, every pull request | lint & types; tests on Python 3.12 and 3.13; Terraform and Ansible checks; the image: hadolint, build, non-root and refusal checks, Trivy scan |
| **Security** | same + every Monday | gitleaks (whole history), pip-audit (CVEs), Bandit rules and Semgrep, zizmor (the workflows themselves), Checkov (Ansible, Dockerfiles, Terraform) |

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

## 10. Running the model on your own server

`lab/scripts/provision-host.sh` prepares an Ubuntu host for the model and the lab once (Docker,
kernel settings, swap, Ollama allowed to keep two models loaded, models pulled); our development
host is a 10-vCPU, 32 GB virtual machine without GPU. Useful commands on the server:

```bash
ollama list                   # installed models
ollama ps                     # models currently in RAM, and their context size
ollama stop <model>           # free the RAM now
ollama pull <model>           # install a model
free -h                       # memory: a ~30 B model in 4-bit ~19 GB + bge-m3 ~1.5 GB + Wazuh ~4 GB
systemctl status ollama       # service state; journalctl -u ollama -f for logs
```

**Reasoning models.** Some models (qwen3, for example) think before they answer, which costs
minutes per call on a CPU. Measured with qwen3: `think: false` alone still let it reason aloud in
the answer; `/no_think` alone moved the reasoning to a hidden field (150 s, once a wrong verdict);
both together with a JSON Schema answered in about 10 s. `SOCA_LLM_THINK=false` sends the first
switch to any server; `SOCA_LLM_PROMPT_SUFFIX` is model-specific: `/no_think` for qwen3, empty
for other models.

## 11. The SOC lab (Wazuh)

The lab runs on any Docker host (this machine or another one); its files live in `lab/` (full reference: [lab/README.md](../lab/README.md)).

```bash
# from your machine, if the lab runs on another host (SOCA_VM_SSH=user@host in .env)
make lab-sync          # copy lab/ to ~/sre-soc-assistant/lab there (never copies secrets)

# on the lab host, in the lab/ folder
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
`lab/.env` on the lab host.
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

### Continuous mode: `socassist watch`

Instead of `chat post` by hand, let the assistant watch the indexer
([ADR 0011](adr/0011-continuous-watch.md)):

```bash
uv run socassist watch --dry-run --once   # one cycle on the live indexer: what it would do, nothing changed
uv run socassist chat serve               # terminal 1: buttons and questions
uv run socassist watch                    # terminal 2: Ctrl-C or SIGTERM stops it; it resumes where it stopped
```

Every `SOCA_WATCH_INTERVAL_S` it reads what arrived, correlates the last `SOCA_ENTITY_WINDOW_H`
hours again, and then:

* a **new incident** at or above `SOCA_WATCH_MIN_SEVERITY` is triaged and gets its thread (at most
  `SOCA_WATCH_MAX_TRIAGES_PER_HOUR`; the rest waits, most severe first);
* an incident that **grows** keeps its id: its thread gets an update (new signals, severity), and a
  new triage when it gets worse or gains an ATT&CK technique. The response in progress stays on
  what was approved;
* **failed logins only** (what any server on the Internet receives all day) and incidents below
  the threshold go to one **background-noise** thread per host, summarised every
  `SOCA_WATCH_DIGEST_MIN` minutes. One success, or anything else from the same address, and the
  incident leaves the noise for its own thread.

State lives in `.data/watch/` (cursor, tracked incidents, triaged snapshots that `chat serve`
reads). External intelligence services are not asked unless you add `--external-intel`, and
then each indicator only once per run. List your administrators' public addresses in
`SOCA_TRUSTED_SOURCES`, or their own sessions become incidents.

`uv run socassist health` tells whether `watch` and `chat serve` are working, not only running
(`OK`, `WARNING` when the indexer or the war room fails, `CRITICAL` when one is silent or
stopped), from the heartbeat each writes in `.data/health/`: the check a company's monitoring
runs ([deployment.md](deployment.md#9-operate)).

## 12. Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `Ollama unreachable at …` | wrong `SOCA_OLLAMA_HOST`, server stopped, or its network not reachable from here | `curl <url>/api/tags` from this machine; start Ollama, the VPN or `make tunnel` |
| `Ollama unreachable at http://localhost:11434` with a remote server | tunnel not open | `make tunnel` |
| Dashboard does not load | the address is not one of `LAB_DASHBOARD_IP_1/2` in `lab/.env` | set it, then `scripts/bootstrap.sh` on the lab host |
| `make tunnel` asks for `SOCA_VM_SSH` | no SSH target set | add `SOCA_VM_SSH=user@host` to `.env` |
| `make tunnel` hangs | the SSH client waits for an interactive login (some VPN SSH services print a URL) | open the URL or log in once by hand |
| `Model … missing` | model not pulled on the server | `ollama pull <model>` on the server |
| The answer starts with "We are given…" or takes minutes | qwen3 thinking mode | keep `SOCA_LLM_THINK=false` and `SOCA_LLM_PROMPT_SUFFIX=/no_think` |
| A runbook is never cited, `test_the_shipped_knowledge_base_is_sealed` fails | the runbook changed after the manifest was sealed | review the change, then `uv run socassist kb seal` and commit `knowledge/MANIFEST.sha256` with it |
| `bind: Address already in use` | another tunnel or a local Ollama uses 11434 | `pgrep -af 11434`; reuse it or stop it |
| Warning `Prompt used N/N context tokens … truncated` | prompt longer than `num_ctx`: Ollama dropped its **beginning** (the rules) | shorten the context or raise `SOCA_NUM_CTX` (costs RAM and time) |
| `StructuredOutputError: No valid … after N attempt(s)` | the model kept producing invalid output | `SOCA_LOG_LEVEL=DEBUG`, inspect `err.attempts`; simplify the schema or the prompt |
| First call takes much longer | model loading into RAM | normal; `keep_alive` keeps it loaded afterwards |
| Very slow answers | CPU inference (~10–14 tokens/s with a ~30 B mixture of experts) | a GPU or a hosted model; smaller prompts |
| `ReadTimeout` | very long generation | raise `SOCA_REQUEST_TIMEOUT_S` |
| A long run makes no progress for hours | the laptop went to sleep: the process is frozen and its timeout does not count down (`journalctl \| grep "PM: suspend"`) | start long runs under `systemd-inhibit --what=sleep:idle --mode=block timeout 2h uv run socassist eval` |
| `LLM server … HTTP 429` | rate limit of a hosted endpoint, still reached after the retries | wait a minute; fewer `--trials`; or run the large test on a self-hosted model |
| `The answer hit max_tokens` | a reasoning model spent its budget thinking | keep `SOCA_LLM_THINK=false`, or raise `SOCA_LLM_MAX_TOKENS` |
| `SOCA_LLM_BASE_URL is required` | `SOCA_LLM_PROVIDER=openai` without a server | set `SOCA_LLM_BASE_URL` |
| CI fails on `uv sync --locked` | `pyproject.toml` changed without `uv.lock` | `uv lock` and commit the lock file |
| Dashboard answers 503 | still starting (1–3 min after a start) | wait; `docker logs soc-wazuh-wazuh.dashboard-1` |
| Dashboard log: `unable to verify the first certificate` | services use different TLS certificates | restart the whole stack: `docker compose --env-file .env -f wazuh/docker-compose.yml restart` |
| Dashboard log: `duplicated mapping key` | `wazuh.yml` lost the host id `1513629884013` | re-run `scripts/bootstrap.sh` (it re-renders the file) |
| Agent not `Active` | manager unreachable or agent still enrolling | `docker logs soc-targets-<host>-1`; `agent_control -l` on the manager |
| A replay raises no alert | agent not reading the file, or wrong log format | check `runtime/<host>/logs/` got the lines; check the agent's `ossec.conf` `<localfile>` |
| `Cannot read events: SOCA_WAZUH_INDEXER_PASSWORD is not set` | live mode without credentials | `make wazuh-reader` (lab), or set it for your own read-only account; or use `--fixtures` |
| `Cannot read events: … ConnectError` | indexer tunnel not open | `make tunnel-wazuh` |
| `CERTIFICATE_VERIFY_FAILED` / `hostname mismatch` | CA or server name not set | `make wazuh-ca`, then set `SOCA_WAZUH_CA_CERT` and `SOCA_WAZUH_TLS_SERVER_NAME` |
| Unrelated alerts merged into one incident | host links too wide on a busy host | lower `SOCA_HOST_GAP_MIN` (0 = entities only) |
| Edited `local_rules.xml` or `wazuh_manager.conf` has no effect | the manager copies mounted config only at container creation | `scripts/reload-rules.sh` on the VM |
| Archived events stopped after recreating the manager | filebeat's config is reset with the container | re-run `scripts/bootstrap.sh` |
| `IntelError … 429` in the report | external API quota reached | lower `SOCA_INTEL_MAX_LOOKUPS`; results without it are still valid |
| `No embeddings cached: BM25 only` | `make kb` never ran, or runbooks changed since | `make kb` (only changed sections are re-embedded) |
| Triage much slower than usual | the model shares the CPUs with Wazuh | expected on CPU; triage one incident with `-i` |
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
| 7 · Continuous operation | ✅ `socassist watch` (section 11, [ADR 0011](adr/0011-continuous-watch.md)), a remote agent for real logs ([lab/README.md](../lab/README.md#a-remote-agent-real-logs)) |
| 7 · Evaluation | the purple-team run, the ATT&CK Navigator layer, interpreting the metrics |
