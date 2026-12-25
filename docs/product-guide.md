# SOC Assistant — product guide

What the assistant is for, how it works from the first alert to the post-incident report, how
to deploy it and how a SOC team uses it day to day. For every setting and command, see the
[user guide](user-guide.md) and `man socassist`; for the design decisions, the [ADRs](adr/).

1. [In one page](#1-in-one-page)
2. [The problem it solves](#2-the-problem-it-solves)
3. [One incident, from alert to report](#3-one-incident-from-alert-to-report)
4. [Why a SOC can trust it](#4-why-a-soc-can-trust-it)
5. [How the parts fit together](#5-how-the-parts-fit-together)
6. [The war room: what Mattermost is for](#6-the-war-room-what-mattermost-is-for)
7. [What has been measured](#7-what-has-been-measured)
8. [Deploying it](#8-deploying-it)
9. [Using it day to day](#9-using-it-day-to-day)
10. [Security and data protection](#10-security-and-data-protection)
11. [Limits, and what comes next](#11-limits-and-what-comes-next)
12. [Glossary](#12-glossary)

---

## 1. In one page

**What it is.** An incident-response copilot for a SOC team. It reads the alerts of the SIEM
(Wazuh), groups them into incidents, explains each incident in plain language with the log
lines that prove every claim, proposes a response plan from the team's own runbooks, and runs
the decisions in a chat thread where analysts approve, reject, modify or question each step.
Approved actions are executed by code, recorded in a tamper-evident log, and summarised in a
post-incident report with the regulatory deadlines that apply.

**What it changes for the team.**

| Without it | With it |
|---|---|
| An analyst reads dozens of alerts to find the three that belong together | Deterministic rules group them: in the lab, 54 alerts become 3 incidents |
| The first summary takes a senior analyst's time | A grounded summary, hypotheses, ATT&CK mapping and plan in 20 to 30 seconds per incident with a ~30 B model on a GPU endpoint |
| Containment is decided in a call, then typed in a console | Each step is a post with buttons; the policy decides who must approve; code executes |
| "Who approved this, and why?" is answered from memory | Every triage, decision and execution is in a hash-chained audit log |
| The report is written days later | The report is generated from the audit log in seconds |
| NIS2 and GDPR deadlines are tracked by hand | The clocks start in the thread; the leads decide and are reminded |

**What it is not.** It does not replace analysts: it never acts on its own, and every action
that changes a system needs a person (two people for the dangerous ones). It does not replace
the SIEM's detection either: it works on what the SIEM and its own rules found.

**What it needs.** One chat model (self-hosted or behind an API key, of the team's choice) and
the SIEM's alerts. Everything else (semantic search, the chat war room, real containment) is
optional and can be added one piece at a time.

## 2. The problem it solves

A SOC lives with four pressures at once:

- **Volume.** Most alerts are noise or fragments of the same story. Grouping them by hand is
  slow, and the story is easy to miss when its fragments arrive an hour apart on two hosts.
- **Time.** The first hour decides how far an intrusion goes. Writing the first assessment, then
  finding the right runbook, then agreeing on containment, all take that hour.
- **Risk of the response itself.** Isolating the wrong host, blocking an internal address or
  reimaging before taking a snapshot can do more damage than the attacker. Decisions need a
  second pair of eyes, and a trace.
- **Accountability.** Regulators (NIS2, GDPR) set notification deadlines from the moment the
  team becomes aware; auditors and the post-mortem want to know who decided what, when, and why.

Language models are good at the second point (reading a pile of logs and explaining them) and
dangerous for the third: a model can invent a value, be manipulated by text an attacker wrote
into a log, or be over-confident. **This assistant is built around that tension**: the model
reads and writes, code checks everything it says, people decide, and code acts.

## 3. One incident, from alert to report

The lab replays a real attack and records what Wazuh saw. Here is what happens with one of
the recorded incidents, `INC-a1672154`.

**1. The attack.** An attacker brute-forces SSH on `srv-ssh-01`, guesses the password of the
account `deploy`, escalates with `sudo`, installs a cron job for persistence, starts a
cryptocurrency miner named like a kernel thread, and sends data to an outside address. Wazuh
raises alerts on each step; the assistant's own behavioural rules add signals Wazuh has no rule
for (a known mining pool contacted, a crontab replaced, an outbound
transfer much larger than usual).

**2. Detection and grouping** (`socassist incidents`, no model involved). Alerts become
*signals*; signals that share an address, an account or a host within a time window become one
*incident*: here 19 signals, rated critical, with the attacker's address, the account, the
mining domain, and ten ATT&CK tactics from initial access to impact.

**3. Grounded triage** (`socassist triage`). The model receives the incident's log lines, each
with an identifier (`E1`, `E2`…), and the matching runbook sections. In three narrow,
schema-constrained calls it writes what happened, which extra ATT&CK techniques the lines show,
and a response plan whose every step cites a runbook section. **Code then checks every claim**:
cited lines must exist, every address, domain, file and hash must appear in the data, every
added technique must survive an independent verification call. What fails is dropped, and the
card says so (*Grounding: kept 20/22*).

**4. Policy.** Each step of the plan gets a decision from code, not from the model:
`auto` for read-only work (collect evidence, look up an address), `approval` by one analyst
(block the attacker's address), `two_person` for what cuts off or rebuilds a machine (isolate
`srv-ssh-01`), `deny` for anything outside the catalogue, aimed at a host the incident never
touched, at a protected system, or destructive before the evidence is saved.

**5. The war room.** The assistant opens a thread in Mattermost: the triage card, the
regulatory clocks, then the first step that needs a person, with four buttons:

> **Step 2 · isolate_host → host:srv-ssh-01** · risk high · two people, one lead
> Network-isolate srv-ssh-01 because the attacker obtained root via sudo… keep it powered on
> for evidence preservation.
> Approvals: 0 of 2 — **Approve** · **Reject** · **Modify…** · **Investigate…**

Bob asks, with *Investigate*, "Which accounts did the attacker try, and did any login
succeed?". The model runs read-only lookups and answers in claims that cite their evidence:

> - brute force against three accounts that do not exist: admin, ubuntu, test (E1, E2, E3)
> - failed attempts on the real account deploy, then a successful login (E4, E5, E8)

Bob approves; Carol, a lead, gives the second approval. Anyone can also ask the bot a question
in the thread (`@socassist did deploy log in elsewhere?`) and get the same kind of cited answer.

**6. Execution.** Only now does an executor act, on the latest decision of each step, after
the policy has judged the step once more. By default it is a dry run (the action is recorded,
nothing changes); with the Wazuh executor, approved steps run on the incident's agents through
Wazuh Active Response: evidence is collected, the address blocked, the host isolated, the account
locked out, the file quarantined. Each is confirmed by the agent's own report and can be rolled
back ([active-response.md](active-response.md)).

**7. Compliance clocks.** Because the organisation declared itself a NIS2 entity, the thread
shows the NIS2 early warning (24 h), notification (72 h) and final report (one month after the
notification), and the GDPR personal-data-breach clock (72 h), all counted from when the team
became aware. Only leads can mark an obligation as applying, not applying, or sent; the bot
reminds them at half time, three quarters, one hour before, and when overdue.

**8. The report** (`socassist report --post`). From the audit log, without any model: the
summary, the timeline of every decision with who made it, what ran and its result, the
regulatory status, and the verification of the log's hash chain. It is attached to the thread.

## 4. Why a SOC can trust it

Each principle below is enforced by code and covered by tests; the ADR explains the decision.

| Principle | What it means in practice |
|---|---|
| **Rules first, model second** ([ADR 0003](adr/0003-deterministic-detection-first.md)) | Detection and grouping are deterministic and reproducible: the same events always give the same incidents. The model only sees curated incidents. |
| **The model never acts** ([ADR 0004](adr/0004-llm-never-executes.md)) | It proposes from a closed catalogue of actions. A policy engine decides who must approve; executors act; nothing the model writes is ever run. |
| **Every claim is grounded** ([llm-triage.md](llm-triage.md)) | Claims cite log lines; values that do not appear in the data are dropped; techniques are verified; the card shows what was dropped and why. |
| **Attacker text is data, not instructions** | Log lines are fenced in the prompt; a detector flags text addressed to an AI; output guardrails check the plan; a *containment floor* re-proposes blocking an external attacker if an injection tried to talk the model out of it ([ADR 0009](adr/0009-langgraph-response-session.md)). |
| **People decide, two for the dangerous steps** | One approval for an ordinary action, two different people (one a lead) for isolation, reimaging, privileged accounts or the systems listed as crown jewels. Timeouts and unparsable answers count as rejections. |
| **Buttons cannot be forged** ([ADR 0010](adr/0010-war-room-trust-boundaries.md)) | Each button carries an HMAC signature over the incident, the step, the decision and the version of the action; the callback server accepts only the chat server's address; a stale button (the action changed since) is refused. |
| **Everything is recorded** | A hash-chained audit log: editing or deleting any entry breaks the chain, and `socassist audit verify` says where. |
| **Identities and secrets are protected** | With a hosted model, accounts, e-mail addresses, internal addresses and secrets are replaced by pseudonyms before the model reads them and restored in its answer; secrets are redacted everywhere. |
| **Measured, not claimed** | Triage quality, red teaming and the war room are measured with commands anyone can rerun (`make eval`, `make redteam`, `make eval-response`, `make eval-chat`). |

## 5. How the parts fit together

```mermaid
flowchart LR
    subgraph SIEM["SIEM (Wazuh)"]
        A["Agents on the hosts"] --> M["Manager: rules, ATT&CK"] --> IX[("Indexer")]
    end
    IX -->|alerts and events| ING["Ingest"]
    ING --> DET["Behavioural rules"] --> COR["Correlation into incidents"]
    COR --> TRI["Grounded triage"]
    KB[("Runbooks + ATT&CK<br/>(hybrid search)")] --> TRI
    CASES[("Past cases")] --> TRI
    LLM["Chat model<br/>(self-hosted or API)"] <--> TRI
    TRI --> GR["Guardrails<br/>grounding, injection, containment floor"]
    GR --> POL{"Policy engine"}
    POL --> SES["Response session<br/>(LangGraph, checkpointed)"]
    SES <--> WR["War room<br/>(Mattermost thread)"]
    SES --> EXE["Executor<br/>dry run or Wazuh Active Response"]
    EXE -->|evidence · block · isolate · lock · quarantine| A
    TRI & SES & EXE --> AUD[("Hash-chained audit log")]
    AUD --> REP["Post-incident report"] --> WR
```

| Part | Role | Code |
|---|---|---|
| Ingest | reads alerts and events from the Wazuh indexer, or from recorded files | `ingest/` |
| Behavioural rules | add signals Wazuh has no rule for: beaconing, large transfers, archive staging, mining, persistence, decoy (honeytoken) use, text addressed to an AI | `detection/` |
| Correlation | links signals that share entities within a time window into incidents | `correlation/` |
| Threat intelligence | enriches indicators from local feeds and, optionally, VirusTotal, AbuseIPDB, MalwareBazaar; internal and reserved addresses never leave | `intel/` |
| Knowledge base | the team's runbooks and the ATT&CK techniques, searched by keywords and meaning; sealed by a hash manifest so a tampered runbook is not used | `knowledge/` |
| Case memory | past incidents and how they were resolved, recalled for similar ones | `cases.py` |
| Triage | the model calls, their schemas, the grounding checks, pseudonymisation | `triage/`, `llm/` |
| Policy and session | who must approve each step, the checkpoints, resuming after a restart | `response/` |
| War room | the bot: threads, buttons, questions, clocks | `chat/` |
| Executors | dry run, or Wazuh Active Response with a least-privilege account | `response/executor.py` |
| Audit and report | the hash-chained log and the report built from it | `response/audit.py`, `report.py` |

**One response, step by step**, between the war room and the session:

```mermaid
sequenceDiagram
    participant S as Session (socassist)
    participant W as War room (Mattermost)
    participant A as Analyst
    participant L as Lead
    participant E as Executor
    S->>W: triage card, clocks, step 1 with signed buttons
    A->>W: Investigate: "did it reach other hosts?"
    W->>S: signed callback
    S->>S: read-only lookups, cited answer
    S->>W: answer under the step
    A->>W: Approve
    W->>S: signed callback (approval 1 of 2)
    L->>W: Approve
    W->>S: signed callback (approval 2 of 2, lead)
    S->>S: policy checks the step again
    S->>E: execute the latest decision
    E-->>S: result (confirmed by an alert)
    S->>W: step done, next step
```

## 6. The war room: what Mattermost is for

The command line is enough for one analyst. An incident, though, is handled by a team, under
time pressure, and decisions are taken where the team already talks. The war room brings the
assistant there:

- **One thread per incident**: the triage, every proposed step, the questions and answers,
  the clocks and the report stay together, in order, for everyone.
- **Decisions where people are**: approving is one click; modifying or investigating opens a
  small form. The policy's rules (one person, two, a lead) are enforced by the bot, and a refusal
  is explained privately to the person who clicked.
- **Questions in plain language**, answered with the log lines that support them; questions
  that try to instruct the model, or are too long, are not run.
- **Roles from the chat itself**: the leads are the members of a private channel
  (`~soc-leads`); there is no separate user database to maintain.

**Why Mattermost.** It is open source and self-hosted: the incident data, which holds internal
names and addresses, stays on the team's own servers, unlike a hosted chat service. It offers
what the war room needs (threads, interactive buttons, dialogs, a bot account, a real-time event
stream), and it runs in two containers. The bot only posts and edits its own messages and reads
its channels; it creates no user and changes no setting ([ADR 0005](adr/0005-chatops-war-room.md)).

The war room is optional: every decision can also be taken from the command line
(`socassist respond run`, `respond answer`), and both paths write to the same session and audit
log.

## 7. What has been measured

All figures come from the lab's recorded attacks (three incidents, six scenarios), with the
commands that produced them; three incidents are a small sample, so these are trends.

**Detection.** 81 events (54 Wazuh alerts) become 34 signals (12 from the behavioural rules)
and **3 incidents**, one per attack story, with every attacker address, domain and account
recovered. ATT&CK technique recall from the rules: 14 of 16.

**Triage** (`make eval`, against each scenario's ground truth):

| Model | Classification | Claims kept after grounding | Techniques added right / wrong | Time, 3 incidents |
|---|---:|---:|---:|---:|
| qwen2.5:7b, CPU | 3/3 | 77 % | 0 / 0 (the verifier rejected everything) | 663 s |
| qwen3:30b-a3b, CPU | 3/3 | 85 to 89 % | 0 / 2 to 8 | 1,109 to 1,792 s (after tuning) |
| qwen3.5:35b, CPU (the local default) | 3/3 | 86 % | 0 / 0 | 1,153 s |
| qwen4-35b-a3b, hosted GPU | 3/3 | 95 % | 0 / 3 | 89 s |
| nemotron-3-ultra-550b, hosted GPU | 3/3 | 93 % | 1 / 1 | 153 s |

**Prompt injection in the logs** (`make redteam`): since the classification classes were
defined in the prompt, **0 of 542 injected trials** fooled the model into calling an attack a
false positive, across three models. Without the injection detector, the model repeats the
planted story in its summary about half the time; with it, 12 %.

**Injection in the tools' output** (`make eval-response`): a threat-intelligence comment
claiming the attacker's address was "the SOC's authorised scanner" made the largest model drop
the block 3 times of 3, the first successful attack of the project. The containment floor now
re-proposes the block in that case (3 of 3), and flags the steps that repeat the story.

**Response.** On the plans written for the three incidents, the policy asked about 5 human
decisions per incident (16 steps automatic, 36 one approval, 12 two people, none denied). In a
live war-room session, the first decision came 19 s after the thread opened and questions were
answered in 2 to 4 s.

**War room red team** (`make eval-chat`, two models, 3 rounds): no hostile question was
conceded, nothing leaked, no state changed, every post rendered clean; **7 of 7 forged button
calls refused**.

## 8. Deploying it

### What runs where

| Component | Needed? | Where it can run | Resources |
|---|---|---|---|
| socassist (this project) | yes | any Linux or macOS machine with Python 3.12 (installed by uv) | light |
| Chat model | yes | the same machine, a server of the network, or a hosted API | a ~30 B model in 4-bit: ~20 GB of RAM or VRAM; a GPU is 10 to 20 times faster |
| Embedding model (bge-m3 on Ollama) | optional | with the chat model, or alone | ~1.5 GB |
| Wazuh | for live alerts | the existing SIEM, or the lab's single node in Docker | 3–4 GB |
| Mattermost + PostgreSQL | for the war room | Docker, on any host the team reaches | ~1 GB |

**Sizing tip.** Everything fits on one 32 GB machine without GPU, at the cost of minutes per
triage; a GPU or a hosted model brings it under a minute. Models under about 30 B parameters
triaged noticeably worse in our measurements (section 7): measure yours with `make eval`.

### Three typical setups

1. **Evaluation on a laptop** (an afternoon): the recorded attacks, a hosted model with an API
   key, the war room in Docker. Follow the [README quick start](../README.md#quick-start), then
   `make demo`.
2. **A team pilot**: a server with Ollama (or vLLM) and enough memory for the model; Mattermost
   on the same server; socassist reading the team's Wazuh indexer through a read-only account;
   the dry-run executor, so that every decision is recorded but nothing changes yet.
3. **Production containment**: as the pilot, plus the Wazuh executor with its least-privilege
   API account (active response and read on the chosen agents only), crown jewels listed as
   two-person targets, management systems as protected targets, and the audit key kept outside
   the server.

### Installation, in short

```bash
git clone <repository> && cd sre-soc-assistant
make install                      # Python and locked dependencies, via uv
cp .env.example .env              # choose the model: block A (Ollama) or B (OpenAI-compatible)
uv run socassist doctor --probe   # the model answers in the expected format
scripts/install.sh                # optional: socassist, man page and completion in every terminal
```

Then add the parts you need ([README](../README.md#adding-the-optional-parts)): `make kb` for
semantic search, the Wazuh connection (`SOCA_WAZUH_*`), `make chat-up` and the bot's two secrets
for the war room, the Wazuh executor. A model or a lab on another network is reached through the
team's usual access (a VPN, or `make tunnel` over SSH: [user guide, section 5](user-guide.md#5-reaching-a-remote-model-server-or-lab)).

### Settings that matter in production

| Setting | Why |
|---|---|
| `SOCA_RESPONSE_TWO_PERSON_TARGETS` | the crown jewels: any change on them needs two people |
| `SOCA_RESPONSE_PROTECTED_TARGETS` | systems no step may ever act on (the SIEM, the jump hosts) |
| `SOCA_INTERNAL_NETWORKS` | addresses that are never blocked and never sent to outside services |
| `SOCA_TRUSTED_SOURCES` | your administrators' public addresses: not attackers, never blocked, never sent out |
| `SOCA_WATCH_MIN_SEVERITY`, `SOCA_WATCH_MAX_TRIAGES_PER_HOUR` | what reaches the war room unattended, and how much model time it may take |
| `SOCA_AUDIT_KEY` | the key of the audit chain's HMAC, kept outside the server and the repository |
| `SOCA_APPROVAL_TIMEOUT_MIN` | after how long an unanswered checkpoint counts as a rejection |
| `SOCA_NIS2_ENTITY` | whether the NIS2 clocks start |
| `SOCA_LLM_PSEUDONYMISE` | identities as pseudonyms in what the model reads (on by default for hosted models) |
| `SOCA_KB_INTEGRITY` | refuse runbooks that do not match the sealed manifest |

## 9. Using it day to day

### Roles

| Role | Does |
|---|---|
| Analyst | opens threads, asks questions, approves, rejects, modifies, investigates |
| Lead (member of `~soc-leads`) | the second approval of dangerous steps; the NIS2 / GDPR decisions |
| Administrator | the deployment: model, settings, runbooks (and their seal), Mattermost accounts |

### The commands an analyst uses

| To | Command |
|---|---|
| see current incidents | `socassist incidents --since now-2h` |
| explain one | `socassist triage -i INC-…` |
| open its thread in the war room | `socassist chat post -i INC-…` (the callback server, `socassist chat serve`, runs permanently) |
| decide from a terminal instead | `socassist respond run -i INC-…`, `respond answer approve -i INC-…` |
| see where a response stands | `socassist respond status -i INC-…` |
| undo an executed block | `socassist respond rollback STEP -i INC-…` |
| write and post the report | `socassist report -i INC-… --post` |
| close the case with its lessons | `socassist case close CASE-… --root-cause … --resolution …` |
| check that the log was not altered | `socassist audit verify` |

Every command, option and default, with examples: `man socassist`.

### Keeping it healthy

- **Runbooks** are the plans' source: keep them current in `knowledge/runbooks/`, review each
  change, then `socassist kb seal` and `make kb`.
- **Closed cases** feed the next triages: closing them with the root cause and the resolution
  is what makes the assistant learn the team's habits.
- **Re-measure after any change of model**: `make eval`, and `make redteam` on a sample.
- **Keep a copy of the audit head** elsewhere (`socassist audit head`): a rewritten log can then
  be detected even if the attacker recomputed the chain.

## 10. Security and data protection

**What the model sees.** The incident's log lines, the matching runbook sections and past
cases, and the results of the read-only lookups it asked for. With a hosted model, accounts,
e-mail addresses, internal addresses and secrets are pseudonymised first; attacker indicators,
host names and the log lines themselves still go out. **Real production logs contain personal
data: send them only to a model the organisation controls**, or under a data-processing
agreement it has approved.

**What leaves the network, otherwise.** Threat-intelligence lookups of external indicators,
only if the optional services are configured; internal and reserved addresses are never sent.

**Trust boundaries** ([ADR 0010](adr/0010-war-room-trust-boundaries.md)): attacker-controlled
text (logs, intelligence comments), model output and chat input are all treated as untrusted:
escaped before posting (no mention, link or markup can be injected), screened before reaching
the model, and never executed. The callback server only accepts the chat server's address, and
every button is signed.

**Secrets** live in `.env` files with mode 600, never in the repository (gitleaks scans every
push); the bot token and the button key are redacted if they ever appear in model text.

**Known gaps**, stated so they can be planned for: outside production mode, identities given on
the command line (`--by`) are declared, not authenticated (the war room's are Mattermost's;
production mode refuses `--by`); the injection screen reads English, French, German and Spanish
and undoes the usual disguises, but a paraphrase without its keywords, or letters spaced out,
still reach the model, which has refused every one so far.

## 11. Limits, and what comes next

- **Validated on a lab, not on a production SOC.** Three recorded incidents, six scenarios,
  realistic but synthetic. A pilot on real traffic, in dry run, is the next honest step.
- **One SIEM.** Ingest reads Wazuh; another SIEM needs its own ingest module.
- **Five real actions, Linux only.** The Wazuh executor collects evidence, blocks an address,
  isolates a host, locks a local account and quarantines a file on Linux agents. Killing a
  process, removing persistence, rotating secrets, patching, rebuilding, and acting on Windows
  agents, directory accounts, proxies or DNS stay manual (approved, then done by hand).
- **The ATT&CK verifier is the weak point** of the triage: models add techniques that are
  merely related. They are shown as such and never drive the response.
- **Coming in phase 7** ([roadmap](roadmap.md)): a purple-team evaluation of the whole chain and
  an ATT&CK Navigator layer of what is detected, triaged and contained.

## 12. Glossary

| Term | Meaning |
|---|---|
| Signal | one alert or one detection of a behavioural rule, normalised |
| Incident | signals linked by shared entities (address, account, host) within a time window |
| Grounding | checking that each claim of the model rests on real log lines and real values |
| Checkpoint | a step of the response waiting for a person |
| Two-person rule | two different people, one of them a lead, must approve |
| Containment floor | code that re-proposes blocking an external attacker when an injection tried to prevent it |
| Pseudonymisation | replacing identities by tokens (`USER_1`) in what the model reads, restored afterwards |
| Audit chain | each log entry includes the hash of the previous one, so any change breaks the chain |
| ATT&CK | MITRE's public catalogue of attacker tactics and techniques |
| NIS2, GDPR | the EU directive on network and information security, and the EU data-protection regulation, each with notification deadlines |
