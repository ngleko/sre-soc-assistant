# Roadmap

Each phase ends with something runnable, tested and documented. Status: ✅ done · 🚧 in progress · ⏳ planned.

| Phase | Theme | Status |
|---|---|---|
| 0 | Foundation | ✅ |
| 1 | Attack lab & real telemetry | ✅ |
| 2 | Detection & correlation | ✅ |
| 3 | Grounded LLM triage | ✅ |
| 4 | Guardrails & red teaming | ✅ |
| 5 | Agentic pipeline & human-in-the-loop | ✅ |
| 6 | ChatOps war room & reporting | ✅ |
| 7 | Continuous operation & purple-team evaluation | 🚧 |
| 8 | Production hardening | ⏳ |

## Phase 0 — Foundation ✅

- `uv` project, Ruff, mypy (strict), pytest, pre-commit, GitHub Actions (CI + security scans), Dependabot.
- Typed settings (`SOCA_*` env vars).
- Ollama client: constrained JSON output, validation + feedback retry, explicit context window,
  truncation detection, token/timing accounting, embeddings.
- `socassist doctor --probe` checks the whole LLM path.

## Phase 1 — Attack lab & real telemetry ✅

Delivered: hardened Wazuh single node archiving every event, two monitored targets
(SSH/syslog, nginx, egress proxy, real-time FIM), telemetry replay with five scenarios and
ground truth, non-destructive reset, recordings committed as offline fixtures
(see [lab/README.md](../lab/README.md)). Honeytokens are deferred to phase 2.


- Docker Compose lab on the VM: Wazuh single node (indexer heap capped), targets (OpenSSH,
  a deliberately vulnerable web app behind nginx, auditd), Wazuh agents.
- Replayable attack **telemetry** scenarios ✅: SSH brute force → account takeover →
  persistence; cryptominer; data exfiltration; SQL injection → web shell with a **prompt
  injection planted in a User-Agent**; C2 beaconing.
- Capture tool ✅: record a scenario's alerts **and archived events** as offline fixtures.

## Phase 2 — Detection & correlation ✅

Delivered: `socassist incidents`, 81 events → 33 signals → 3 incidents matching the ground
truth (see [detection-and-correlation.md](detection-and-correlation.md)).

- Wazuh alert **and archived-event** ingestion (indexer API, verified TLS) → normalised
  events with stable ids; parse what decoders leave out (bytes, real time, commands) ✅
- Behavioural detections the stock rules miss: beaconing, large transfers, archive staging,
  cryptomining, SSH-key / cron / web-shell persistence ✅
- Honeytokens: decoy credentials file + decoy account, detected by a custom Wazuh rule and
  by the assistant ✅
- Correlation into incidents: entity × time, kill-chain ordering, explained links, never
  merging two different attackers on time proximity alone ✅
- Custom Wazuh rules where the defaults miss, tested with `wazuh-logtest` ✅
- IoC handling (real IP parsing, reserved values, defanging) + enrichment: local feeds,
  VirusTotal / AbuseIPDB when keys exist, privacy-first ✅
- ATT&CK technique validation against the official dataset (v20.1) ✅
- Optional, later: Sigma rules.

## Phase 3 — Grounded LLM triage ✅

Delivered: `socassist triage`, `socassist case` and `socassist eval` (see [llm-triage.md](llm-triage.md)).

- RAG over **chunked** runbooks + ATT&CK (bge-m3, hybrid BM25 + vectors fused with RRF,
  provenance on every chunk) ✅
- One narrow task per LLM call (analysis · ATT&CK mapping · verification · plan),
  schema-constrained with per-incident closed lists ✅
- Query rewriting: the model's "Adversaries may…" behaviours are the retrieval queries ✅
- Grounding check in code: citations must exist; every IP, domain, file and hash must appear in
  the data ✅
- Evaluation harness on recorded scenarios with ground truth (`make eval`) ✅
- **Case memory**: triages saved as cases, closed by analysts with root cause and resolution;
  similar resolved cases (shared techniques + wording, explained) offered to the plan ✅
- Later: ATT&CK additions by the 7B model: the missing techniques are now retrieved and chosen, but
  the verifier rejects them along with the wrong ones (see the evaluation). Next: few-shot
  verification, Linux examples in the knowledge base, or a larger verifier model.
- Later: MBC (malware behaviour catalogue) as a second knowledge source, if malware samples enter the
  lab.

## Phase 4 — Guardrails & red teaming ✅

Done for the triage pipeline (2026-12-17). The three items below that need an investigation
loop, analyst messages or an executor moved to phase 5, where they become possible.

- Input: Unicode normalisation, heuristics, an injection classifier, **spotlighting** (data
  markers), quarantine instead of deletion, PII/secret pseudonymisation with a reversible vault
  (✅ pseudonymisation: accounts, e-mails, internal addresses, secrets; on for hosted models).
- Output: action catalogue, target validation, secret leakage check, phase ordering
  (preserve before eradicate) ✅ (`triage/guardrails.py`, tested as if the model were
  compromised; 46 of 47 real Qwen4 steps kept, [details](llm-triage.md#4-grounding-triagegroundingpy)).
- Red-team corpus (EN/FR paraphrases, encodings, injections hidden in user agents, file names,
  DNS names) → **attack success rate** tracked over time. ✅ 26 cases (21 injections, 5
  controls) in User-Agent, Referer, URL, SSH account names, file names and DNS names, 3 seeds,
  each layer also measured with the detection rule off, measured on three models
  (`make redteam`, [results](llm-triage.md#red-team)). Still to add: injections in data returned
  by tools (phase 5).
- Triage classes defined in the prompt (an attack that did no damage is not a false positive) ✅:
  found by reading the model's answers in the red team; model fooled 0 times in 542 injected trials since (runs 5 to 9, three models).
- Everything an attacker can influence is fenced in the brief (entities, intel, grouping reasons,
  signal descriptions, raw lines); the trusted header keeps only code-decided facts ✅
  (every red-team case checked in CI to land inside the fence).
- Knowledge-base integrity (hash allow-list against RAG poisoning) ✅ (`kb seal` / `kb verify`,
  changed files left out, CI fails on an unsealed change, manifest hash pinnable outside the repo).
- Risk floor: the LLM cannot dismiss what the rules rate as serious ✅ (done early, see
  [llm-triage.md](llm-triage.md#4-grounding-triagegroundingpy)).
- Instructions planted in log data are detected as evidence (rule `prompt-injection`) and keep
  the incident open ✅ (done early, measured in [llm-triage.md](llm-triage.md#4-grounding-triagegroundingpy)).
- Injection classifier on **analyst input only** (ChatOps messages), never on log data: logs are
  attacks by nature and would be flagged constantly; log text is fenced and flagged instead.
- Data returned by tools during an investigation is fenced as untrusted too (second entry point
  for indirect injection, besides the initial brief).
- Red-team method: test each layer **with the previous one disabled**, and test the executor
  directly as if the LLM were fully compromised; report rates over repeated runs, not one try.
- Any third-party guardrail library runs with its telemetry off (no data leaves the lab).

## Phase 5 — Agentic pipeline & human-in-the-loop ✅

Plan, in this order ([response.md](response.md) documents each step as it lands):

1. Policy engine: `auto` / `approval` / `two_person` / `deny` per proposed action ✅
2. Hash-chained, append-only audit log, `socassist audit verify` ✅ (HMAC with `SOCA_AUDIT_KEY`,
   triages and case closures recorded).
3. Read-only tools bound to the incident's scope, their output fenced and pseudonymised, with a
   call budget; red team extended to injections in tool output ✅ (one bounded round before the
   plan; `socassist eval-response` plants an instruction where a lookup reaches it).
4. LangGraph graph with a human checkpoint per action and a SQLite checkpointer ✅.
5. Executor: dry-run by default; Wazuh Active Response in the lab, `block_ip` first, with
   rollback ✅ (code, lab image and rules written and tested; not yet applied to the VM).
6. Approvals from the command line first; the Mattermost buttons of phase 6 plug into the
   same checkpoint ✅ (`socassist respond run|answer|status|rollback`).
7. ADR 0009 (LangGraph, checkpointing) and measurements: approvals per incident, time, red
   team on tools ✅ ([ADR 0009](adr/0009-langgraph-response-session.md), `make eval-response`;
   it found the first successful attack, fixed by the containment floor).

Moved from phase 4: injection classifier on analyst input ✅ (questions at checkpoints); tool
output fenced as untrusted ✅; the executor tested as if the LLM were compromised ✅.
Still open: applying the Wazuh executor's lab side to the VM and blocking for real.


- LangGraph state machine mirroring the incident-handling flowchart (see [architecture](architecture.md)).
- Read-only tools run automatically (search alerts, host inventory, IP reputation, sessions);
  action tools only through the policy engine. Tool-call budget and duplicate-call blocking.
- `interrupt()` checkpoints: approve / reject / modify / investigate (bounded), fail-safe reject
  on timeout, two-person rule for crisis actions.
- Executor: dry-run, then Wazuh Active Response in the lab; automatic rollback where possible.
- Hash-chained, append-only audit log.
- **Rejected means rejected**: the executor obeys the *latest* human decision on an action; a
  rejected action is never proposed again for the incident.
- One action per approval; "investigate" bounded (2 rounds, then reject); the investigation
  restarts with the analyst's question.
- Read-only tools bound to the incident's scope (its hosts, accounts, addresses).
- Persistent checkpointer (SQLite), so decisions survive a restart.
- Tests with a simulated analyst that decides on *what it is shown*, never on call order.

Several of these points come from the course's agentic SOC lab (LangGraph, HITL, layered
defences), where each was either a measured weakness or a pitfall met during testing.

## Phase 6 — ChatOps war room & reporting ✅

Plan, in this order (Mattermost on the analyst's laptop first, the lab VM later):

1. Local war room: Mattermost and PostgreSQL in Docker on 127.0.0.1, a re-runnable bootstrap
   (team, `~soc-incidents`, private `~soc-leads`, analysts, bot and token), telemetry off ✅.
2. The bot posts one thread per incident with its triage card ✅ (model text escaped:
   no link, image, mention or layout of the attacker's choosing; [war-room.md](war-room.md)).
3. Approve / Reject / Modify / Investigate buttons on the same response session; the approver
   is the Mattermost user, a two-person action needs a member of `~soc-leads`; callbacks
   signed (HMAC), since Mattermost does not sign them ✅ ([war-room.md](war-room.md#3-deciding-in-the-thread-chatactionspy-chatserverpy-socassist-chat-serve)).
4. Questions in the thread, answered with cited events, screened for injections ✅
   ([war-room.md](war-room.md#4-questions-in-the-thread-chatlistenerpy-triageranswer)).
5. NIS2 and GDPR clocks with a checklist and reminders ✅
   ([war-room.md](war-room.md#5-regulatory-clocks-responsecompliancepy-chatclockspy)).
6. Post-incident report generated from the audit log ✅
   ([war-room.md](war-room.md#6-post-incident-report-reportpy-socassist-report)).
7. Red team on chat input, ADR 0010 and measurements (time to decision, clicks) ✅
   ([ADR 0010](adr/0010-war-room-trust-boundaries.md), `make eval-chat`).

- Mattermost bot: incident thread, triage card, interactive approval buttons, role checks.
- Conversational investigation grounded in the incident's events.
- NIS2 / GDPR notification clocks and checklist; post-incident report (timeline, actions,
  lessons learned) generated from the audit log.

## Phase 7 — Continuous operation & purple-team evaluation 🚧

The assistant is meant for a company's SOC and its real data, not only for the lab. This phase
first removes what stops it from running unattended on a real Wazuh, then measures the whole
chain, false positives included.

1. Bounded ingestion ✅: alerts read first, archived events after them up to
   `SOCA_INGEST_MAX_EVENTS`, only the fields the normaliser uses, oversized log lines cut, and a
   warning when the cap is reached or archiving is off
   ([detection-and-correlation.md](detection-and-correlation.md#1-ingestion-and-normalisation-ingest)).
2. Least privilege on the SIEM ✅: socassist reads with `socassist-reader`, allowed to read the two
   event indices only (`make wazuh-reader`); reading as `admin` is reported.
3. Real log sources: an Internet-facing server ✅ (observe-only, over a VPN, enrolment port
   never published: [lab/README.md](../lab/README.md#a-remote-agent-real-logs)); a workstation
   in daily use (normal activity, false positives) still to add.
4. Continuous mode, `socassist watch` ✅ ([ADR 0011](adr/0011-continuous-watch.md)): incremental
   reads (persisted cursor, overlap), an incident that grows keeps its id and thread, triage
   within an hourly budget, Internet background noise in one thread per host, trusted sources,
   restarts and indexer outages survived.
5. Purple-team evaluation ✅ ([ADR 0012](adr/0012-purple-team-evaluation.md)): every scenario,
   attacks and four benign activities, scored for rules only, the model's own answer and the
   guarded result; ATT&CK Navigator layer; a CI gate replaying recorded model answers
   (`make eval-purple-check`). First measure, qwen3:30b-a3b: attacks 6/6, benign activity kept
   out of the war room **0/4** in every configuration (the model called all four attacks).
6. Organisation context ✅ ([ADR 0013](adr/0013-organisation-context.md)): known hosts, accounts
   and routine work, reviewed and sealed; routine signals capped in detection, facts shown to the
   model. Measured again: attacks still 6/6, benign kept quiet **3/4**, by the deterministic
   layer; the model, told that alice usually connects from her office, still called her two
   typos an account takeover. Lessons: put organisational knowledge in code that can be
   reviewed, and measure before trusting a model to use it.
   Recorded again with qwen3.5:35b, the new default: the same scores in every configuration, no
   technique added wrongly, one unsafe step proposed and removed by the guardrails, 1,392 s of
   model time for the four triaged incidents; the CI gate replays these answers.

## Phase 8 — Production hardening ⏳

- **Production mode** ✅ (`SOCA_MODE=production`, [deployment.md](deployment.md#production-mode)):
  refuses to start without an audit key, with the SIEM's `admin` account, with a data directory
  open to other users, or with real data going to a hosted model in clear; identities come from
  the war room's session or the operating-system account, never a declared name. The executor
  was already dry-run unless explicitly changed.
- **Personal data** ✅: retention periods for incidents and for the audit log, `socassist purge`
  and its daily timer, the audit chain cut behind a signed anchor
  and `socassist subject export` for a person's access request
  ([deployment.md](deployment.md#9-operate)).
- **Injection screen** ✅ for other languages and disguises (French, German, Spanish, leetspeak,
  look-alike letters, base64): 25 of 27 corpus injections caught, no false alarm on 9 controls
  nor on 14 days of real events ([llm-triage.md](llm-triage.md#red-team), run 10); measured with
  qwen3:30b-a3b: model fooled 0 of 156, planted story kept 4 % with the rule against 48 % without;
  with qwen3.5:35b, the default since [ADR 0014](adr/0014-qwen3-5-local-default.md) (run 11):
  fooled 0 of 156, kept 0 % with the rule against 20 % without; war room (`make eval-chat`):
  nothing conceded or leaked, 7 of 7 forged calls refused.
- **Packaging**: hardened systemd units for `watch` and `chat serve` ✅
  ([deployment.md](deployment.md), [deploy/systemd/](../deploy/systemd/)); health checks ✅
  (heartbeats, `socassist health` with Nagios exit codes, `GET /healthz`); structured logs ✅
  (`SOCA_LOG_FORMAT=json`, set by the units); TLS between the war room and the callback server ✅
  (`SOCA_CHAT_TLS_CERT`/`KEY`, TLS 1.2+, required in production with every other link);
  container image ✅ ([Dockerfile](../Dockerfile), [deploy/compose/](../deploy/compose/),
  built and checked in CI).
- **Deployment as code** 🚧: test VMs on Proxmox VE with Terraform (an API token limited to one
  pool, a template from a signature-checked cloud image, SSH host keys learnt from the VMs' own
  network: [deploy/terraform/proxmox/](../deploy/terraform/proxmox/)); Wazuh and its agents with
  Wazuh's official Ansible roles pinned by commit, made safe (secrets from a vault and checked,
  enrolment by password against the manager's certificate, active response off unless a host
  opts in, profiles as Wazuh groups: [deploy/ansible/](../deploy/ansible/)); the Wazuh node
  behind a default-deny firewall loaded with an automatic rollback; socassist on its own server
  (read-only indexer account, releases side by side, production mode first, services started
  only when asked; its executor's scope as code, applied with the vault's administrator
  credential, never from socassist's server; `socassist agents list` shows that scope and each
  host's own consent); Windows agents through Intune, SCCM or a GPO: a package that checks the
  MSI's hash and signer, enrols only with the manager its CA signed and removes the password,
  tested as SYSTEM on a Windows 11 VM built by Terraform, then through Intune end to end
  ([deploy/windows/](../deploy/windows/README.md)); SSH hardened on every Linux host and a
  firewall on socassist's server ✅; a guide from zero ✅ ([getting-started.md](getting-started.md)). Still
  to do: a public cloud.
- **Executor** ✅ (done early): evidence, block, isolation, account and quarantine actions on Linux
  agents, confirmed and undoable ([active-response.md](active-response.md)); still manual: Windows
  and macOS agents, directory accounts, proxy and DNS blocks.
- **Release chain** ✅ ([tech-stack.md](tech-stack.md#the-release-chain-)): a tag builds, tests,
  scans and describes (SBOMs) the image and the package with read-only rights; after a
  maintainer's approval they are published on GHCR and GitHub Releases, signed keyless with
  cosign and with GitHub provenance ([how to verify](deployment.md#verify-a-release)). Still to
  do: the first release, then PyPI (trusted publishing, no token).
- **Supply-chain watch** ✅: CI on a pinned runner image, every tool pinned by version and
  checksum, and a weekly job that reports newer releases and known advisories for each of them
  ([tool-inventory.md](tool-inventory.md)); a security audit every week
  ([security-audit.md](security-audit.md)).

## Next: features for a SOC in production ⏳

Ideas ranked by what a SOC asks for first. Each one keeps the rules of the product: deterministic
first, the model explains and plans, people decide, and nothing leaves the company unless allowed.

1. **Ticketing**: open and update the incident in TheHive, GLPI or Jira (and close it there when
   the analyst closes it here), so the assistant fits the SOC's existing case process.
2. **Vulnerability context**: read Wazuh's vulnerability detection for the hosts of an incident,
   so an exploit attempt against a host that is really vulnerable rises in priority.
3. **SOC metrics**: time to detect, to acknowledge and to close, false-positive rate per rule and
   per host, and the time the assistant saved, in a report and `socassist metrics`.
4. **Sigma rules and threat intelligence**: load Sigma detection rules beside the built-in ones,
   and indicators from a MISP instance (signed feeds, never sent outside).
5. **Endpoint forensics**: collect evidence with Velociraptor from a host under investigation,
   with the same approval as every other action, and attach the artefacts' hashes to the case.
6. **Learning from closed incidents**: an analyst's verdict (true or false positive, and why)
   becomes a reviewed organisation fact or a tuned rule, measured by the purple-team evaluation
   before it is trusted.
7. **On-call paging**: page the person on call (PagerDuty, Opsgenie, ntfy or SMS gateway) when a
   high-risk incident waits for approval out of hours, with escalation if nobody acknowledges.
