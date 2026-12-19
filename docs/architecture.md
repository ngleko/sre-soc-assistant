# Architecture

How the SOC assistant is built: the principles it follows, what runs where, the path of one
event from a log line to a closed incident with the technique used at each step, where trust
ends, where state lives, and how the whole is measured. The tools themselves (why Python, uv,
Ollama, LangGraph…) are described in [tech-stack.md](tech-stack.md); each decision has its record
in [adr/](adr/README.md). For a reader new to the project, the [handbook](handbook.md) is the
gentler path, and [deployment.md](deployment.md) is the operator's.

## 1. Principles

Six rules shape every part. When two parts disagree, these decide.

| Principle | What it means in the code | Record |
|---|---|---|
| **Deterministic detection first** | Rules, not the model, decide what is an incident and how serious it is. The model explains and proposes; it can raise concern, never lower it above the risk floor. | [ADR 0003](adr/0003-deterministic-detection-first.md) |
| **The model never acts** | No model output reaches a system without the policy engine, and every change needs the human decision the policy asks for. | [ADR 0004](adr/0004-llm-never-executes.md) |
| **Every claim is grounded** | Each sentence, technique and plan step cites log lines or a runbook section; what cites nothing is removed, not shown with a warning. | [ADR 0006](adr/0006-grounded-triage.md) |
| **Logs are hostile** | Text in logs is written by attackers too. It reaches the model only inside a fence, is screened for injection, and never decides alone. | [llm-triage.md](llm-triage.md) |
| **Data stays home by default** | A local model (Ollama) is the default; a hosted one receives pseudonymised prompts; internal addresses are never sent to an intelligence service. | [ADR 0001](adr/0001-local-llm-with-ollama.md), [ADR 0008](adr/0008-any-openai-compatible-llm.md) |
| **Fail safe, never fail open** | A missing seal, a broken file, a timeout or an unparsable answer gives *more* alerts and *fewer* actions: a rejected step, no routine declared, an undetermined classification. | every module |

## 2. What runs where

```mermaid
flowchart LR
    subgraph HOSTS["Monitored hosts"]
        AG["Wazuh agents<br/>logs · FIM · audit"]
    end
    subgraph SIEM["Wazuh (single node or cluster)"]
        MGR["Manager<br/>rules · decoders · Active Response"]
        IDX[("Indexer<br/>alerts + archived events")]
        API["Manager API :55000"]
    end
    subgraph SOCA["socassist host (no inbound port from the Internet)"]
        W["socassist watch<br/>continuous detection"]
        CS["socassist chat serve<br/>war-room callbacks"]
        CLI["socassist CLI<br/>analysts · leads"]
        DATA[("Data directory<br/>audit · cases · sessions · state")]
    end
    subgraph MODEL["Model server"]
        LLM["Ollama: qwen3 + bge-m3<br/>or any OpenAI-compatible server"]
    end
    subgraph CHAT["War room"]
        MM["Mattermost"]
    end
    AG -->|1514/tcp| MGR --> IDX
    IDX -->|9200/tcp, read-only account| W & CLI
    W & CLI -->|11434/tcp or HTTPS| LLM
    W -->|posts, REST| MM
    MM -->|signed button calls| CS
    CS -->|websocket: questions| MM
    CS & CLI -->|55000/tcp, scoped account| API --> MGR -->|Active Response| AG
    W & CS & CLI --- DATA
```

| Flow | Direction | Account and limits |
|---|---|---|
| Agents → manager | 1514/tcp | agent keys; enrolment (1515) only while enrolling, or keys copied by hand |
| socassist → indexer | 9200/tcp, TLS | `socassist-reader`: read-only on the alert and archive indices (`make wazuh-reader`) |
| socassist → model server | 11434/tcp (Ollama) or HTTPS | local network, VPN or SSH tunnel; never published on the Internet |
| socassist → Mattermost | HTTPS | a bot account in one team, one incident channel, one leads channel |
| Mattermost → `chat serve` | HTTP on the war-room network | button calls are HMAC-signed by socassist (Mattermost does not sign them) |
| socassist → manager API | 55000/tcp, TLS | an API account scoped to the agents socassist may act on (`create-api-user.sh`) |

Every component can live on one host (the lab: 32 GB of RAM, section 9) or on several; the
[deployment guide](deployment.md) covers sizing, network rules and services.

## 3. Code map

`src/soc_assistant/`, by layer. Each module's docstring explains its choices.

| Layer | Module | Responsibility |
|---|---|---|
| **Ingest** | `ingest/models.py` | `Event`, `Entity`, `Rule`: the normalised shape of everything downstream |
| | `ingest/wazuh.py` | indexer client (paged search, bounded fetch), recorded fixtures, `Normaliser` (internal vs external vs trusted addresses) |
| **Detect** | `detection/signals.py` | Wazuh alerts collapsed into bursts; behavioural detectors (beaconing, large transfer, archive staging, mining, persistence, honeytokens, prompt injection) |
| | `detection/injection.py` | cues of text written for an AI reader (MITRE ATLAS AML.T0051) |
| | `attack.py` | the official ATT&CK catalogue: ids validated, revoked ones replaced, tactics derived |
| **Correlate** | `correlation/engine.py` | signals → incidents: union-find over shared entities and host proximity, score, severity |
| | `context.py` | organisation context: routine signals capped, facts for the model (ADR 0013) |
| **Enrich** | `intel/` | local feeds, VirusTotal, AbuseIPDB, MalwareBazaar; internal and reserved indicators withheld |
| | `pipeline.py` | the deterministic chain in one call: `detect()` |
| **Know** | `knowledge/` | runbooks and ATT&CK chunked, hybrid search, sealed by a hash manifest |
| | `cases.py` | case memory: closed incidents recalled for similar ones |
| **Triage** | `triage/brief.py` | the incident as the model sees it: aliases, fence, context above it |
| | `triage/engine.py` | analysis → mapping → lookups → plan → verification; the risk floor |
| | `triage/grounding.py`, `triage/guardrails.py` | what is cited, what is safe; removed items listed |
| | `triage/pseudonymise.py` | the vault: accounts, e-mails, internal addresses and secrets as tokens |
| | `llm/` | Ollama and OpenAI-compatible clients with schema-constrained output; recorded answers |
| **Respond** | `response/policy.py` | auto, approval, two-person or deny, decided by code |
| | `response/session.py` | the LangGraph session: one human checkpoint per action, checkpointed in SQLite |
| | `response/tools.py` | read-only lookups the model may ask for, scoped to the incident and budgeted |
| | `response/executor.py` | dry run, or Wazuh Active Response confirmed by the agent's own alert |
| | `response/audit.py` | the hash-chained (optionally HMAC) append-only log |
| | `response/compliance.py` | NIS2 and GDPR clocks, revisable rulings |
| **War room** | `chat/` | Mattermost client, cards, signed buttons, question listener, callback server, thread map |
| **Operate** | `watch.py` | continuous mode: cursor, tracked incidents, noise digests, triage budget |
| | `report.py` | the post-incident report, from the audit log only |
| | `cli.py`, `config.py` | the `socassist` command; every setting (`SOCA_*`) validated at start-up |
| **Measure** | `evaluation.py`, `redteam.py`, `purple.py`, `chat/redteam.py` | scored runs against ground truth (section 8) |

## 4. One event, end to end

```mermaid
flowchart TD
    E["Log line on a host"] --> A["Wazuh agent"] --> M["Manager: decoders, rules, ATT&CK ids"]
    M --> I[("Indexer: alerts + archives")]
    I --> N["1 · Normalise"] --> S["2 · Signals"] --> C["3 · Correlate"] --> X["4 · Organisation context"]
    X --> T["5 · Threat intelligence"] --> R{"Severity ≥ threshold?"}
    R -- no --> Q["Listed, not posted<br/>(Internet noise: one digest per host)"]
    R -- yes --> B["6 · Brief"] --> L["7 · Grounded triage (model)"] --> G["8 · Guardrails + risk floor"]
    G --> P["9 · Policy"] --> H["10 · Session: human checkpoint per action"]
    H --> Y["11 · Executor"] --> U[("12 · Audit log")]
    H --> U
    U --> O["13 · Report, clocks, case memory"]
```

**1 · Normalise** (`ingest/`). Each Wazuh document becomes an `Event`: time, host, source (auth,
web, proxy, FIM, audit), the fields that matter (user, source and destination address, domain,
URL, path, hash, command) and its entities. Addresses are classed once: internal
(`SOCA_INTERNAL_NETWORKS`), trusted (`SOCA_TRUSTED_SOURCES`: ours, never an attacker), or
external. Lines are bounded in length (`SOCA_INGEST_MAX_LINE_CHARS`) and a fetch in documents
(`SOCA_INGEST_MAX_EVENTS`, alerts read first): when the cap is hit, or when the indexer holds
no archived events, or when socassist reads with the admin account, it says so.

**2 · Signals** (`detection/`). Two engines. Wazuh alerts at or above `SOCA_MIN_ALERT_LEVEL`
are collapsed into **bursts** (same rule, host and linking entities, less than five minutes
apart: eleven failed logins are one signal seen eleven times). **Behavioural detectors** read
the archived events no Wazuh rule matched: periodic connections with low jitter (beaconing), one
transfer over 100 MB, an archiver run as root, miner flags or pool ports, SSH keys, cron and web
scripts added, any trace of a decoy account or file, text addressed to an AI. Every signal cites
its event ids; its ATT&CK ids are validated against the official catalogue, and tactics are
derived from it, whatever the source said.

**3 · Correlate** (`correlation/engine.py`). Signals become incidents with a **union-find**:
two signals join when they share a linking entity (external address, account, contacted
domain, file hash) within `SOCA_ENTITY_WINDOW_H`, or occur on the same host within
`SOCA_HOST_GAP_MIN`, except that host proximity never merges two different actors. The score is
the highest signal level, plus up to 3 for the kill-chain span, plus 1 when a behavioural rule
confirms a Wazuh alert; it maps to low, medium, high, critical. Ids hash the member signals, so
the same events always give the same incidents.

**4 · Organisation context** (`context.py`, [ADR 0013](adr/0013-organisation-context.md)). A
reviewed, sealed YAML file declares routine work. Signals it covers are kept, marked and capped;
the incident is scored on the others, so a nightly backup falls to `low` while one undeclared
signal keeps an attack up. Conditions are ANDed, `sources` hold for every address in the
incident, honeytokens and injection can never be covered, and an unsealed file gives nothing.

**5 · Threat intelligence** (`intel/`). Indicators are looked up in local feeds first, then,
if configured, in VirusTotal, AbuseIPDB and MalwareBazaar, with a budget per run and a cache in
continuous mode. Reserved, internal and trusted indicators are **withheld**: they never leave.
A *malicious* verdict adds to the score.

**6 · Brief** (`triage/brief.py`). The incident is rendered for the model in two zones. Above
the fence, only what code decided: id, severity, window, hosts, techniques, kill chain, and the
organisation context. Inside `<<<LOG LINES … LOG LINES>>>`, everything a log can carry:
entities, signals, raw lines, each with a short alias (`E3`) that answers must cite. The
fence cannot be closed from inside (its markers are defused in the data).

**7 · Grounded triage** (`triage/engine.py`). Narrow model calls, each with a JSON schema the
server enforces (constrained decoding), retried once on invalid output:

1. *analysis*: summary, classification, hypotheses, and the attacker's behaviours written like
   ATT&CK descriptions;
2. *mapping*: each behaviour becomes a search query over ATT&CK (query rewriting); the model may
   only pick among the techniques retrieved;
3. *lookups*: the model may ask read-only questions (`response/tools.py`) about the incident's
   own entities, within a budget;
4. *plan*: runbook sections are retrieved, and each step must cite one (`file:lines`);
5. *verification*: each technique the model added is checked again, alone with its cited lines.

Retrieval is **hybrid**: BM25 finds rare exact tokens (`kworkerd`, `authorized_keys`), bge-m3
vectors find paraphrases, and Reciprocal Rank Fusion merges the two rankings. Runbooks and past
cases come from a directory sealed by a SHA-256 manifest: a changed file is left out (RAG
poisoning). Closed cases that look alike are recalled as precedents.

**8 · Guardrails and risk floor** (`triage/guardrails.py`, `grounding.py`). Every sentence,
hypothesis, technique and step is checked against the data: uncited or invented items are
removed and listed. Plan steps must be in the action catalogue, in the right phase, aimed at an
entity of this incident and never at a protected asset. Secrets are redacted. The **risk floor**:
above `SOCA_TRIAGE_DISMISS_MAX_SEVERITY` (default `medium`) the model may not call an incident a
false positive, and when the logs address an AI it may not dismiss anything; the answer becomes
`undetermined` and the model's own answer is kept for the analyst.

**9 · Policy** (`response/policy.py`). Code decides who approves each step: `auto` (read-only,
evidence), `approval` (one analyst), `two_person` (isolation, destruction, privileged accounts,
crown jewels), or `deny` (out of catalogue, outside the incident, protected, an internal address
to block, a destructive step before evidence was preserved). It repeats the guardrails' checks:
it is the last gate, and must hold for a plan that never went through the triage.

**10 · Session** (`response/session.py`). A LangGraph state machine pauses with `interrupt()`
on one action at a time. The analyst approves, rejects, modifies (checked again, approved again)
or investigates (read-only lookups, bounded). Two-person steps need two different people;
silence or an unparsable answer is a rejection. State is checkpointed in SQLite, so a restart
resumes where it stopped. In the war room the same checkpoint is a post with four buttons, each
carrying an HMAC over the incident, the step, the decision and the version of the question: a
button cannot be forged, moved or replayed ([ADR 0010](adr/0010-war-room-trust-boundaries.md)).

**11 · Executor** (`response/executor.py`). `DryRun` by default. `WazuhActiveResponse` runs
five actions on the incident's agents through the manager API and a `soc-response` script
(collect evidence, block an address, isolate a host, disable an account, quarantine a file),
each with its undo, and waits for the agent's own alert confirming the result. Everything else
stays a manual step for a person.

**12 · Audit** (`response/audit.py`). One JSON line per decision, chained by hash (HMAC with
`SOCA_AUDIT_KEY`), appended under a file lock: triage, approvals, executions, questions,
regulatory rulings, closures. `socassist audit verify` finds the first broken link.

**13 · Report, clocks, memory.** The thread opens the NIS2 and GDPR clocks; leads rule on them,
revise a ruling if needed, and tick reports off, with reminders at half time, three quarters
and one hour before ([war-room.md](war-room.md)). `socassist report` writes the post-incident
report from the audit log alone. `socassist case close` records root cause and lessons, and the
closed case joins the memory recalled for the next similar incident.

### Continuous mode

`socassist watch` ([ADR 0011](adr/0011-continuous-watch.md)) runs steps 1 to 8 in a loop: an
incremental cursor with an overlap reads new events, a 24-hour window is correlated again each
cycle, incidents are tracked across cycles by the events they share (their ids move as they
grow), and only new or grown incidents are triaged, within an hourly budget. Background
Internet noise (failed logins only) becomes one digest thread per host until something else
happens. Snapshots let `chat serve` answer questions about the latest state.

## 5. Trust boundaries

| Channel | Trust | Examples | Handling |
|---|---|---|---|
| Telemetry | **untrusted**: attacker-influenced | log messages, paths, user agents, file names, host names | fenced in the brief, screened for injection, never decides alone, escaped everywhere it is shown |
| Chat | **authenticated, untrusted text** | analysts' questions, button calls | identity from Mattermost; roles checked server side; buttons HMAC-signed; questions fenced and budgeted |
| Knowledge base | **trusted after review** | runbooks, past cases, ATT&CK | sealed manifest (optionally pinned outside the repository); provenance on every chunk |
| Organisation context | **trusted after review** | routine work, hosts, accounts | sealed or pinned; narrow entries only; expiry; never covers decoys or injection |
| Model output | **untrusted until checked** | triage, plan, answers | schema, grounding, catalogue, risk floor, policy |
| External intelligence | **untrusted, advisory** | verdicts | adds to the score, never removes; nothing internal is sent |

## 6. State and storage

Everything lives in the data directory (`SOCA_DATA_DIR`, default `.data/`), owned by the
service account, never committed:

| Path | Content | Written by |
|---|---|---|
| `audit.jsonl` (+ `audit.lock`) | the hash-chained decision log: the evidence | every decision |
| `cases.jsonl` | triaged and closed cases (memory) | triage, `case close` |
| `response.sqlite` | LangGraph checkpoints of open response sessions | session |
| `chat-threads.json` (+ lock) | incident → war-room thread | war room, watch |
| `watch/` | cursor, tracked incidents, snapshots read by `chat serve` | watch |
| `kb/` | cached embeddings of the knowledge base | `kb build` |
| `reports/` | post-incident reports | `report` |
| `eval/` | evaluation results and the ATT&CK Navigator layer | `eval*`, `redteam` |
| `exports/` | data subjects' exports (mode 600) | `subject export` |
| `health/` | each service's heartbeat: last round, next due, what fails | `watch`, `chat serve`; read by `health` |

None of it is kept forever: `socassist purge` (`retention.py`, daily) deletes everything about an
incident idle for `SOCA_RETENTION_DAYS`, and cuts the oldest audit entries after
`SOCA_AUDIT_RETENTION_DAYS` behind a signed anchor that keeps the chain verifiable.

Configuration is environment variables (`SOCA_*`, or a `.env` file of mode 600), validated at
start-up by `config.py`: a wrong value stops the service with a clear message instead of a
surprise at 3 a.m. Secrets (`SOCA_*_KEY`, passwords) are `SecretStr` and never logged.

## 7. Incident lifecycle

```mermaid
stateDiagram-v2
    [*] --> Detected: signals correlated
    Detected --> Quiet: below threshold, routine or noise
    Detected --> Triaged: model + guardrails
    Triaged --> Review: plan with steps to decide
    Review --> Review: approve · modify · investigate · reject (one action at a time)
    Review --> Executing: approved step
    Executing --> Review: next step
    Review --> Notifications: plan finished
    Notifications --> Closed: case close (root cause, lessons)
    Closed --> Memory: recalled for similar incidents
    Closed --> [*]
```

The regulatory clocks run in parallel from the moment the thread opens, whatever the state.

## 8. How it is measured

| Run | Question it answers | Model needed |
|---|---|---|
| `make test` | each part behaves, including on bad model output; detection against each scenario's ground truth; the purple-team gate replayed from recorded answers | no |
| `make eval` | triage quality on the lab incidents: classification, ATT&CK recall and precision, grounding, cost | yes |
| `make eval-purple` | attacks detected and benign work kept quiet, for rules only, the model's own answer and the guarded result; Navigator layer ([ADR 0012](adr/0012-purple-team-evaluation.md)) | yes (`-check`: no) |
| `make redteam` | how often text planted in logs fools the model, per defence layer | yes |
| `make eval-response`, `make eval-chat` | response sessions with a simulated analyst; hostile war-room questions and forged buttons | yes |

## 9. Resource budget (everything on one 32 GB host, as in the lab)

| Component | RAM (approx.) |
|---|---|
| Ollama + qwen3:30b-a3b (Q4_K_M, 8k context) | ~19–20 GB |
| Ollama + bge-m3 (kept loaded next to the chat model) | ~1.5 GB |
| Wazuh indexer (1 GB heap) + manager + dashboard | 3–4 GB |
| Mattermost + PostgreSQL | ~1 GB |
| Lab targets + assistant | ~1 GB |
| **Headroom** | ~4 GB (+ 4 GB swap as a safety net) |

On CPU, one triage takes 2 to 6 minutes; a GPU or a hosted model divides that by ten or more
([deployment.md](deployment.md) for sizing). None of these ports is published on the
Internet: a remote host is reached over a private network or an SSH tunnel.
