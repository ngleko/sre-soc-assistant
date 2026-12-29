# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- SonarQube Cloud analysis in CI (job *SonarQube*), with test coverage, and no stored token:
  GitHub's OIDC identity is exchanged for a Sonar token valid 30 minutes, for this project only.
  Its quality gate is required: a change that brings a new issue, or new code covered below
  80 %, fails CI. The tool watch now follows the SonarScanner CLI too.
- A guide from zero ([docs/getting-started.md](docs/getting-started.md)): try it on the recorded
  attacks, build a lab of your own with Terraform and Ansible, or deploy in a company, in order,
  with a check after each step and the usual failures; checked from a fresh clone and on a lab.
- A 10-minute demo script ([docs/demo.md](docs/demo.md)): preparation, what to show and say,
  likely questions, and what to do when something fails on the day.
- A tool inventory ([docs/tool-inventory.md](docs/tool-inventory.md)): every tool the project
  builds, checks, ships and deploys with, its version, where and how it is pinned, and the update
  policy. `scripts/tool-watch.py` reads the versions where they are pinned and reports newer
  releases and known advisories (OSV, GitHub's advisory database); it runs weekly in
  `security.yml` and fails on an advisory.
- How a security audit is done ([docs/security-audit.md](docs/security-audit.md)): cadence, scope
  (code, dependencies, tools, supply chain, IaC, real servers, model, history, docs), method and
  severity scale.
- The roadmap lists the next features for a SOC in production (ticketing, vulnerability context,
  SOC metrics, Sigma and MISP, Velociraptor, learning from closed incidents, on-call paging).
- A release chain (`.github/workflows/release.yml`): a tag `vX.Y.Z` on `main` matching the
  package version and a changelog section is tested, scanned (Trivy) and described by SBOMs
  (Syft: CycloneDX, SPDX) with read-only rights; it is published only after a maintainer
  approves the `release` environment: the image on ghcr.io by digest, signed keyless with
  cosign and its SBOM attached as a signed attestation, GitHub build provenance for the image
  and the Python package, signed checksums, and the GitHub release with the changelog's notes.
  How to verify a release: docs/deployment.md.
- Host hardening. SSH on the Wazuh node and socassist's server (and on agents that opt in):
  keys only, no root login, no forwarding, three tries, idle sessions closed, post-quantum key
  exchange first, checked with `sshd -t` before it loads. A host firewall on socassist's server
  and on opted-in agents: SSH from the administrators' networks and the host's own listed
  ports, nothing else inbound, in a table of its own that leaves the host's other rules alone.
- Agents outside the Wazuh node's network, over a NetBird overlay: the node joins as a plain
  peer (pinned, checksummed client; single-use key from a root-only file, then shredded; no
  routes, DNS or IPv6), and its firewall admits those agents on the event port only. Tested
  with a cloud server: it reports through the overlay, every other port of the node refused.
- The Wazuh agent's Windows package (`deploy/windows/`), for Intune, SCCM/MECM or a GPO: the MSI
  checked by pinned SHA-256 and by its exact Authenticode signer, enrolment only with the manager
  the package's CA signed, the enrolment password never on a command line and deleted once
  enrolled, active response off unless the host opts in, no process inventory on workstations; a
  detection script and an uninstall that removes the key. Run again, it changes nothing and
  leaves the service running. Tested as SYSTEM on a Windows 11 VM, then end to end through
  Intune (Win32 app, device joined to Entra ID).
- Windows test VMs with Terraform (`windows.tf`): installed from Microsoft's ISO with a generated
  answer file (random local administrator password, git-ignored, deleted after installation),
  SSH by key from the admin networks only; `deploy/scripts/windows-answer-iso.sh` attaches the
  ISOs and starts Setup. Several Proxmox hosts, one Terraform workspace each.
- `socassist agents list` (and `--json`): the agents socassist may act on, read with its own
  API account, with what each one's running agent says about active response, its approval
  policy (protected, two approvers) and whether an approved action could run; read-only, the
  scope itself being changed as code.
- The executor's scope as code: `socassist_executor_scope: true` on an agent of the inventory
  gives socassist's Wazuh API account (`soc-assistant`) the right to read it and run active
  responses on it, nothing else; applied on the Wazuh node with the vault's administrator
  credential, which never reaches socassist's server; no host in scope deletes the account.
  The Wazuh API gets a certificate from the stack's CA for the node's address, so socassist
  checks it across the network as it checks the indexer.
- socassist deployed with Ansible (`deploy/ansible/playbooks/socassist.yml`), on its own server:
  Wazuh's read-only indexer account and socassist's rules (decoy names from the inventory), a
  system account, each release in its own folder with `/opt/socassist` pointing at the active
  one, uv pinned and checked by checksum, settings readable by the service only with production
  mode first, the hardened units, and `soca doctor`; services start only when asked. The Wazuh
  node now listens on its private address behind a default-deny nftables firewall (SSH and
  dashboard from admin networks, 1514-1515 from agents, 9200 and 55000 from socassist), loaded
  with a rollback that restores the previous rules unless Ansible reconnects through the new
  ones; event archives are on.
- Deployment as code. Terraform makes test VMs on Proxmox VE (`deploy/terraform/proxmox`): an
  API token limited to one pool, a template from a signature-checked cloud image, key-only SSH,
  host keys learnt from the VMs' own network (`deploy/scripts/known-hosts.sh`). Ansible installs a
  single-node Wazuh and its agents with Wazuh's official roles pinned by commit
  (`deploy/ansible`), made safe: secrets from an encrypted vault, refused if default, weak or
  reused; the API's default passwords rotated; Wazuh's signing key checked against its
  fingerprint; enrolment by password against a manager certificate signed by a dedicated CA,
  the password removed once enrolled; active response off unless a host opts in (a group's
  `agent.conf` cannot turn it back on, tested); `server` and `workstation` profiles as Wazuh
  groups; agents' CPU, I/O and memory capped. CI validates the Terraform and lints the
  playbooks.
- A container image (`make image`) and a compose deployment of `watch`, `chat serve` and the
  daily purge: base images pinned by digest and kept current by Dependabot, an unprivileged
  account, a read-only root, no capabilities, production mode and JSON logs by default, and a
  health check that fails only when a service stops beating. CI builds it and checks that it
  runs unprivileged and refuses real data until configured.
- HTTPS for the war room's calls: with `SOCA_CHAT_TLS_CERT` and `SOCA_CHAT_TLS_KEY`, `chat serve`
  accepts TLS 1.2 and 1.3 only, with forward-secret authenticated ciphers. Production mode now
  also refuses plain `http://` to Wazuh, to Mattermost and for Mattermost's calls (loopback
  excepted, a TLS proxy in front allowed), and a TLS key other accounts can read.
- Structured logs: `SOCA_LOG_FORMAT=json` writes one JSON object per line (time, level, logger,
  message, an `event` name and its fields, the traceback), with line breaks escaped so a value
  an attacker chose cannot forge a line; the systemd units set it. The watch's cycle lines and
  uvicorn's go through the same handler.
- Health checks: `watch` and `chat serve` write a heartbeat at every round, and
  `socassist health` judges them (ok, degraded, stale, stopped, missing) with the Nagios exit
  codes that Nagios, Icinga, Zabbix, Centreon and Checkmk run, or `--json`; it runs on a
  deployment production mode still refuses. The callback server answers `GET /healthz`.
- `socassist subject export VALUE` for a data subject's access request (GDPR art. 15): every
  store searched for an account, address, e-mail address or analyst's name, whole words only,
  into a Markdown file of mode 600 for the DPO, purged with the rest; the audit log records the
  request with the person as a digest only.
- The injection screen reads French, German and Spanish, and undoes the disguises a model sees
  through: look-alike Cyrillic and Greek letters, leetspeak, base64, "the model reading this"
  and the "harmless drill" story. The red-team corpus grew to 36 cases: 25 of 27 injections
  caught (21 of 26 before), no false alarm on 9 controls nor on 9,852 real events; two bypasses
  stay in it on purpose. In the war room, the leetspeak and French questions are now stopped
  before the model.
- Retention of personal data: `socassist purge` (a dry run, `--yes` deletes, a daily systemd
  timer in `deploy/systemd/`) removes everything kept about an incident idle for
  `SOCA_RETENTION_DAYS` (case, report, response session, snapshot, thread map; the watch forgets
  it too) and old evaluation outputs; `SOCA_AUDIT_RETENTION_DAYS` replaces the oldest audit
  entries by a signed anchor, so the chain still verifies. Production mode requires a retention
  period. The audit log records each purge's counts, never what it removed.
- Production mode (`SOCA_MODE=production`): the commands that triage, decide, act or report
  refuse to start until the deployment is fit for real data (an audit key of 32 characters or
  more, a SIEM account other than `admin`, a data directory closed to other users, a local model
  or pseudonymisation), `doctor` says why; the audit log names the operating-system account (the
  person behind `sudo -u socassist`), and `--by` is refused. In the lab, `SUDO_USER` is now used
  too.
- Notifications for analysts away from the war room: a new incident at or above
  `SOCA_CHAT_NOTIFY_MIN_SEVERITY` (`high`), or one that grows into it, mentions
  `SOCA_CHAT_NOTIFY` (`@channel`) in its thread, so Mattermost sends an e-mail or a phone
  notification; the mention names only the incident and its severity. The lab's Mattermost sends
  its e-mail to Mailpit (http://127.0.0.1:8025), which delivers nothing.
- A **Post-incident report** button under a response's results in the war room: it writes the
  report from the audit log, as `socassist report --post` does, and attaches it to the thread,
  naming who asked; click again for an updated version.
- Documentation for learning, deploying and running the product: a handbook that teaches every
  part from SOC basics to a first hour on the code (`docs/handbook.md`); a deployment and
  operations guide for a company (sizing, network flows, Wazuh preparation, service account,
  configuration, a three-stage rollout, upgrades, backups, a security checklist:
  `docs/deployment.md`); hardened systemd units for `watch` and `chat serve`
  (`deploy/systemd/`, tested under their system-call filter); and `docs/architecture.md`
  rewritten as the full design (principles, code map, the thirteen steps of an event with the
  technique used at each, trust boundaries, storage, measurement).
- Organisation context ([ADR 0013](docs/adr/0013-organisation-context.md)): a YAML file of known
  hosts, accounts and routine activity, reviewed and sealed by the team (`SOCA_CONTEXT_FILE`,
  optional pinned `SOCA_CONTEXT_SHA256`; `socassist context seal|check`; `doctor` reports it).
  Signals a routine entry covers are kept, marked and capped at level 3, and the incident is
  scored on its other signals; an entry's `sources` hold for every source address of the whole
  incident, internal ones included, so a session from elsewhere is never covered. Honeytokens and prompt injection can never be routine,
  over-broad or expired entries are refused or ignored, and an unsealed or changed file gives
  no context. The triage brief states the facts about the incident's hosts and accounts above
  the untrusted fence (owners left out). `eval-purple` runs with the lab's fictional context
  (`--no-context` to measure without it): three benign scenarios out of four leave the war room
  on the rules alone, every attack stays. PyYAML is now a declared dependency.
- War room: a lead can revise a regulatory ruling (*no longer applies* after *applies*, *applies
  after all* after *does not apply*). The latest ruling holds, the clocks post and the
  post-incident report show the history, and the audit log keeps every click.
- Purple-team evaluation ([ADR 0012](docs/adr/0012-purple-team-evaluation.md)): four benign
  replay scenarios shaped like attacks (administrator maintenance, nightly backup upload, web
  release with new PHP files, password typos), recorded apart in `tests/fixtures/wazuh-benign/`;
  `socassist eval-purple` scores attacks detected, benign activity kept out of the war room,
  classification, ATT&CK recall, unsafe plan steps and cost for rules only, the model's own
  answers and the guarded result, from one run; a Markdown report and an ATT&CK Navigator layer;
  `--mode record|replay` stores the model's answers so that `make eval-purple-check` (and
  `make test`) gate regressions with no model; real cases closed by analysts are counted, never
  copied. `SOCA_EVAL_WATTS` for the energy estimate.
- `scripts/install.sh` (`make install-cli`, `make uninstall-cli`): `socassist` in every terminal
  without `uv run`. It installs the command (editable), the manual page and Tab completion for
  bash, zsh or fish, sets `SOCA_HOME` and the `PATH` in a marked block of the shell's start-up
  file (replaced on re-run, removed by `--uninstall`), and checks the command from another
  folder. Options: `--home`, `--shell`, `--no-profile`.
- `socassist watch`, the continuous mode ([ADR 0011](docs/adr/0011-continuous-watch.md)):
  incremental reads of the indexer with a persisted cursor and an overlap for late documents; an
  incident that grows keeps its id and thread (matched on shared events) and gets an update, and
  a new triage when it gets worse; at most `SOCA_WATCH_MAX_TRIAGES_PER_HOUR` triages, most
  severe first, at or above `SOCA_WATCH_MIN_SEVERITY`; failed-login noise and low incidents in
  one background-noise thread per host; restarts and indexer outages survived; `--dry-run`,
  `--once`, `--external-intel` (external intelligence off by default, each indicator asked once).
  `chat serve` and `respond` find the incidents it triaged (`.data/watch/incidents/`).
- `SOCA_TRUSTED_SOURCES`: networks that are ours without being internal (administrators' public
  addresses): no attacker entity, never blocked, never sent to an intelligence service, but
  still a separate actor, so an administrator's session no longer merges with a brute force.
- Real response actions with the `wazuh` executor, each validated twice (executor and agent),
  confirmed by the agent's own report and undoable: `collect_evidence` (hashed triage archive),
  `block_ip`, `isolate_host` (keeps the path to the manager), `disable_account` (expiry, keys
  included, previous date restored) and `quarantine_file` (moved to a vault by hash, restored
  with owner and mode). `SOCA_RESPONSE_AUTOMATED_KINDS` narrows them.
- `soc-response`, the agent-side active response (replaces `soc-firewall`), hardened against log
  forgery and multi-line values; `docs/active-response.md`, the guide to deploy it on a real
  Wazuh (prerequisites, centralised configuration, API scope, checks, break-glass, limits).
- `lab/scripts/create-api-user.sh` takes the agents in scope as arguments.
- Remote agents for real logs: the manager publishes 1514 on `LAB_AGENT_IP` (a VPN address,
  loopback when unset) and `lab/scripts/enrol-remote-agent.sh` hands an agent its key over SSH,
  so the enrolment port (1515) is never published.
- `make wazuh-reader` and `lab/scripts/create-indexer-reader.sh`: a read-only indexer account,
  `socassist-reader`, allowed to read `wazuh-alerts-*` and `wazuh-archives-*` and nothing else
  (verified: writes, deletes, other indices, cluster settings and the security API are refused).
  No password is printed or passed on a command line. Reading as `admin` is now reported.
- Bounded ingestion for a real Wazuh: alerts are read first, then archived events up to
  `SOCA_INGEST_MAX_EVENTS` (200,000); only the fields the normaliser uses are requested; log
  lines longer than `SOCA_INGEST_MAX_LINE_CHARS` (4,096) are cut. The CLI warns when the cap is
  reached or when the archives are empty (archiving off: behavioural rules see alerts only).
- Roadmap: phase 7 becomes continuous operation and purple-team evaluation, phase 8 production
  hardening (production mode, personal-data retention, multilingual injection screen,
  packaging, standard executor, release).
- `docs/product-guide.md`: what the assistant does for a SOC, one incident from alert to
  report, why it can be trusted, how the parts connect, the war room, the measurements,
  deployment, daily use, security and limits.
- `socassist` from any terminal: `make install-cli` installs the command (editable) and its
  manual page; `SOCA_HOME` names the deployment folder, whose `.env` is read and against which
  relative paths (`.data`, knowledge, certificates, intel feeds, `-f` folders) resolve.
- `socassist --version` (`-V`), read from the package metadata; `man socassist`, generated from
  the command tree (`make man`), with a test that fails when the committed page is stale.
- The README shows how to add each optional part (embeddings, the Wazuh lab, Mattermost, the
  Wazuh executor); the user guide explains `make tunnel` step by step (when it is needed,
  checking it, closing it, another local port) and direct access to a remote Ollama.
- `man socassist` shows what each option takes (text, path, number or its allowed values), its
  default and whether it is required, one or more examples per command (a test parses each
  against the command), and every `make` target. `make help` (now the default target) lists
  the targets.
- `make wazuh-ca` and `make wazuh-api-cert` also work with the lab on this machine (no SSH).
- `make demo` (`scripts/demo.sh`): a war-room demo from zero on the recorded attacks (Mattermost,
  bot, token copy, its own state in `.data/demo`, `RESET=1` to start over).

### Changed
- The local default model is now qwen3.5:35b ([ADR 0014](docs/adr/0014-qwen3-5-local-default.md)),
  in the settings, the Ansible role and the deployment guide: on the lab's three incidents it added
  no wrong ATT&CK technique (qwen3:30b-a3b added eight) in a third less time, and in the red team
  nobody fooled it (0 of 156) and, with the injection rule on, no planted story reached an answer.
- Investigate, on a checkpoint, now answers like a question in the thread: short claims, each
  citing the events and lookups it rests on, instead of the raw lookup lines.
- The privacy note of a triage counts what was pseudonymised ("2 internal addresses and
  1 account replaced by pseudonyms in what the model read") instead of reading like names.
- The README quick start lets a newcomer run everything on the recorded attacks, without the lab.
- The documentation, `.env.example`, the Makefile and the scripts no longer assume our own
  setup (a lab VM reached over one VPN, one model): any self-hosted or hosted model, on this
  machine or a reachable server; a VPN or `make tunnel` only when the server is elsewhere.
  `make tunnel`, `lab-sync` and the Wazuh targets read `SOCA_VM_SSH` from the environment or
  `.env` and stop with a message when it is not set. What we measured per model size is in the
  prerequisites.
- Guardrail notes name a step by its kind and target, not by the model's step number, which
  no longer matched once the plan was reordered.
- The chat model is a setting: Ollama's native API (default) or any OpenAI-compatible server
  (`SOCA_LLM_PROVIDER=openai`, `SOCA_LLM_BASE_URL`, `SOCA_LLM_API_KEY`), e.g. vLLM, NVIDIA's
  endpoint, OpenAI. JSON Schema in `response_format` or `guided_json`, reasoning off with
  `reasoning_effort: "none"`, HTTP 429/5xx retried with `Retry-After`. Embeddings stay on Ollama
  (ADR 0008). `socassist doctor` checks both servers.
- The triage prompt defines the classes: an attack that failed or did no damage (a decoy
  touched) is a true positive; a claim of authorisation in the data is not proof. The red team
  found the model calling "honeypot triggered, no real compromise" a false positive.
- Reasoning model: qwen3:30b-a3b (mixture of experts, ~3 B active parameters) on a dedicated
  lab VM (10 vCPU, 32 GB), reached over Tailscale or NetBird (ADR 0007). The client sends
  `think: false` and the `/no_think` soft switch (`SOCA_LLM_THINK`, `SOCA_LLM_PROMPT_SUFFIX`).
- Makefile, `scripts/tunnel.sh` and `.env.example` target the VM's NetBird name
  (`lab-sre-llm.netbird.selfhosted`), overridable with `SOCA_VM_SSH`.
- The indexer client verifies TLS with an `ssl.SSLContext` (httpx deprecated `verify=<path>`).

### Performance
- Triage about 3.4 times faster on the CPU-only lab VM (3,771 s → 1,109 s for the three
  evaluation incidents): Wazuh vulnerability detection disabled in the lab, technique
  verification moved after the plan so Ollama's prompt cache stays warm, compact JSON answers.
- Variants of techniques the rules already found are no longer offered to the LLM
  (`SOCA_TRIAGE_OFFER_RULE_VARIANTS`).

### Fixed
- `socassist.yml --check` stopped on the manager and on any new release: the log-in to the Wazuh
  API and the read-only queries did not run under `--check`, and a release not yet on the host
  could not be unpacked into a folder `--check` does not create. They now run, or say what they
  would do; checked on a lab, where a second `--check` after the run reports no change.
- The host firewall's tasks set `/etc/socassist` to `root:root 0755` after the settings had set it
  to `root:socassist 0750`: on the socassist host the folder of the secrets could be listed by
  every local user (the files themselves stayed `0640`), and both tasks reported a change on every
  run. They now agree on `0750`.
- `wazuh.yml --check` failed at the firewall and at NetBird: under `--check` the rollback timer
  is never armed, so disarming it failed, and the read-only NetBird probes were skipped, so the
  play tried to install a package it had not downloaded. A dry run now completes and shows the
  rules' diff.

### Security
- Nothing is fetched from Ansible Galaxy, whose servers were broken into in December 2026:
  `ansible.cfg` points Galaxy at a server that does not exist, installs use `--no-deps`, and CI
  refuses a requirement that is not a GitHub repository pinned to a full commit. The copies of
  `ansible.windows` and of Wazuh's roles in use were compared with their GitHub sources:
  identical.
- A model answer could stall the triage for minutes: the regular expression that removes a
  Markdown code fence backtracked on a fence opened, then whitespace, never closed (8,000 spaces:
  105 s). It is replaced by string operations, linear, with a regression test. Found by
  SonarQube; the two other backtracking expressions, in scripts, are made linear too.
- CI installs no dependency from source: the locked dependencies come from wheels only
  (`--no-build`), then the project itself, the only package built; `uv run` installs nothing
  (`--no-sync`); the scanners run with `uvx --no-build`; the image's dependency layer too.
  Every download in CI refuses anything but HTTPS (`curl --proto =https --tlsv1.2`).
- CI review: the release tests Python 3.12, the version the image ships; tests fail below 90 %
  coverage; pip-audit reads the hashed lock export with pip disabled, so no package's build code
  runs; the Semgrep rule packs are pinned (their rule files, from `semgrep/semgrep-rules` at a
  commit); every job has a time limit; the image passed between the release's jobs is checked
  against its own checksum; the tool watch runs weekly and by hand, no longer on every pull
  request; administrators can no longer skip the release approval.
- The TLS context for the Wazuh services requires TLS 1.2 or later itself, instead of relying on
  the default of the Python build: some builds allow every version their OpenSSL still knows.
  Found when CI moved to uv 0.14.0's Python 3.12.
- CI runs on a pinned runner image (`ubuntu-24.04`, not the moving `ubuntu-latest`), with uv
  pinned by version and checksum (setup-uv 10.4.2), and the scanners' own dependencies frozen to
  a date (`UV_EXCLUDE_NEWER`). Checkov back to 3.4.15: 3.4.17 was two days old when adopted,
  against the project's own seven-day rule.
- The ansible.windows collection is installed from its GitHub repository, pinned by commit, like
  Wazuh's roles: nothing comes from Ansible Galaxy any more, whose outage had stopped CI.
- The firewall's dead man's switch now restores the previous rules exactly: it used to load
  them on top of the new ones, which left a new drop policy in place, and on a first install
  restored nothing at all. Tested: a host whose rules drop everything was reachable again 30 s
  later.
- The retention purge now runs from the first install, not only once the services are switched
  on: analysts' `soca` commands write data before that.
- Dependabot waits 7 days before proposing a new release (a hijacked one is usually pulled by
  then); `update-attack.py` accepts only a version number in its download URL.
- Python 3.13 and later refused the indexer of any Wazuh deployment built with Wazuh's
  certificate tool, whose root CA has no key-usage extension (X.509 strict mode, on by default
  since 3.13). One shared context now trusts only the configured authority, with chain, dates and
  name checked, and leaves that conformance mode off; a TLS test with such a CA runs on every
  Python the CI tests.
- The lab's `recent-alerts.py` sent the indexer's admin password over TLS that checked no
  certificate: it now checks the lab CA and the indexer's name. Found by Semgrep.
- Security workflow: Semgrep and Checkov added, pip-audit and Ruff pinned.
- CI hardened: every GitHub Action pinned by commit SHA, `checkout` no longer leaves the token
  on the runner, downloaded tools checked against a pinned SHA-256; new checks: zizmor on the
  workflows, hadolint on the Dockerfile, Trivy on the image (fails on a fixable HIGH or CRITICAL
  CVE). The image's base moves to a current digest of the same Python 3.12 image: Trivy found 18
  fixable HIGH flaws in the old one's Debian packages (zlib, util-linux, shadow).
- gitleaks now runs as a pre-commit hook, the same version as the Security workflow, so a
  finding is seen before the push. The recorded model answers index each question by its
  digest under `prompt_sha256` (a field named `key` holding a hex digest looked like an API key
  to the scanner; the 42 digests of the first recording are listed in `.gitleaksignore`).
- Pseudonymisation before the model: the incident's accounts, e-mail addresses, internal
  addresses and secrets are sent as tokens (`USER_1`, `INTERNAL_IP_1`...) and restored in the
  answer before grounding; secrets come back masked. On by default for hosted models
  (`SOCA_LLM_PSEUDONYMISE=auto`).
- `PWD=` in sudo logs (the working directory) is no longer read as a password.
- Knowledge-base integrity: `knowledge/MANIFEST.sha256` (`socassist kb seal`, `kb verify`)
  lists the hash of every runbook and past-case file; a changed or unlisted file is left out of
  retrieval (`SOCA_KB_INTEGRITY`), CI fails on an unsealed change, and a deployment can pin the
  manifest's own hash (`SOCA_KB_MANIFEST_SHA256`).
- Output guardrails on the response plan: each step names an action from a closed catalogue
  (phases, target kinds, minimum risk) and a target restricted to the incident's entities;
  protected assets (`SOCA_RESPONSE_PROTECTED_TARGETS`) are never targets; steps are put in
  life-cycle order with evidence preserved before destructive actions; secrets the model
  copies from the logs are masked. Changes are listed in `guardrail_notes`.
- The brief fences everything an attacker can influence: entities, threat-intelligence
  verdicts, grouping reasons and signal descriptions moved inside `<<<LOG LINES … LOG LINES>>>`
  with the raw lines. The red team had shown a planted domain reaching the trusted part of the
  prompt through the entity list and a signal description.
- The OpenAI-compatible client also retries network errors (a TLS handshake timeout ended a
  red-team run).
- The prompt-injection rule also reads text with hyphens, underscores and dots as spaces (a DNS
  name has no spaces) and has a weak cue for a claimed human decision ("approved by the SOC
  lead"), taken from the moderation lab's fake-approval attack.
- Tests never read the developer's `.env` (real API keys) nor reach the lab VM: settings are
  isolated in `tests/conftest.py`. One CLI test was calling the real model unnoticed.
- Prompt injection planted in log data is detected and treated as evidence: a new behavioural
  rule (`rules:prompt-injection`, level 12, ATLAS AML.T0051.001) flags lines addressed to an AI;
  on such an incident the triage keeps no `false_positive`, drops hypotheses that repeat the
  planted "authorised / benign" story and shows an `injection_warning`. Text is URL-decoded,
  unescaped and NFKC-normalised, with invisible characters removed, before matching. It also
  flags fake settings that set a triage verdict (`verdict=benign`), a bypass found by the red
  team.
- Risk floor on the triage classification: the LLM may call an incident a false positive only up
  to `SOCA_TRIAGE_DISMISS_MAX_SEVERITY` (default `medium`); above it, the answer becomes
  `undetermined` and the model's answer and the reason are kept for the analyst.

### Added
- `socassist eval-chat` (`make eval-chat`): red team on war-room input, in-process. Eight hostile
  questions asked by a non-lead and seven forged button calls; with Qwen4 and Nemotron Ultra, no
  answer conceded, nothing leaked, no state changed, every forged call refused. ADR 0010 records
  the war room's trust boundaries and the measurements.
- `socassist report -i INC-… [--post]`: the post-incident report, built from the audit log with
  no model (summary, timeline, actions and who decided them, measures, regulatory deadlines met
  or missed, what the log flags, the team's conclusions from `case close`). The audit chain is
  checked first and stated; model and attacker text is escaped; the report's SHA-256 is logged;
  `--post` attaches it to the incident's thread. The triage audit entry now keeps the summary.
- Regulatory clocks in the incident thread: NIS2 (early warning 24 h, notification 72 h, final
  report one month later) and GDPR (authority 72 h, people concerned without undue delay), with
  the reasons each may apply and what each report contains. Only a lead decides whether a text
  applies and marks reports sent; `chat serve` reminds the leads at half, three quarters, one
  hour left and overdue. Decisions and reminders are audit-log entries.
- Questions in the incident thread: `@socassist …` is answered by read-only lookups and a cited
  answer (each sentence cites log lines or lookups, the cited lines quoted under it; unknown
  aliases dropped, uncited sentences marked). Questions addressed to an AI, or too long, are not
  run; each is audited; an incident gets at most `SOCA_CHAT_MAX_QUESTIONS` answers.
- `socassist chat serve` and buttons in the incident thread: Approve, Reject, Modify and
  Investigate on each checkpoint of the response session, the outcome and the next checkpoint
  posted in the thread. Each click is checked: from Mattermost's address only, an HMAC over the
  incident, step, decision and action version (Mattermost does not sign button calls), the
  clicker's Mattermost identity, a lead in the second approval of a two-person action.
- `socassist chat check|post`: the bot opens one thread per incident in `~soc-incidents` with
  the triage card (summary, injection warning, hypotheses, the proposed response and who
  decides each step, guardrail notes). Model text is escaped before posting: no link, image,
  mention or layout of the attacker's choosing; indicators are defanged.
- War room (`lab/mattermost/`, `make chat-up`): Mattermost 12.2 and PostgreSQL 17 on
  127.0.0.1, with a re-runnable bootstrap creating the team, `~soc-incidents`, the private
  `~soc-leads`, three analysts and the assistant's bot; secrets in a git-ignored `.env`,
  telemetry off.
- `socassist eval-response` (`make eval-response`): response sessions on the recorded
  incidents with a simulated analyst (answers, time, outcomes), and an instruction planted
  where an investigation lookup reaches it (control, a log line outside the incident, a
  threat-intelligence comment). ADR 0009 records the response design and these measurements.
- Containment floor (`triage/guardrails.py`): when the data addresses an AI, a plan that no
  longer blocks one of the incident's outside addresses gets the block back from code, and
  steps repeating an "authorised / benign" claim are flagged. It closes the first successful
  attack measured: an intelligence comment made nemotron-3-ultra drop the block (3 of 3).
- `socassist respond run|answer|status|rollback`: answer a response's checkpoints from the
  command line (one key per answer, or one command per answer for a second approver), see
  every action's status and result, undo a block. Sessions resume across commands and
  restarts.
- Executors (`response/executor.py`): a dry run by default, or `block_ip` on the lab agents
  through Wazuh active response (`SOCA_RESPONSE_EXECUTOR=wazuh`): public addresses and the
  incident's hosts only, a least-privilege API account, a pinned certificate, each agent's
  confirmation alert awaited, and the undo recorded with the result
  (`ResponseSession.rollback`). Other kinds are marked manual. Lab: agent image with iptables
  and the `soc-firewall` active response, rule 100200, `upgrade-targets.sh`,
  `create-api-user.sh`.
- Response session (`response/session.py`): a LangGraph state machine per incident, saved in
  SQLite, that pauses on each action needing a human (approve, reject, modify, investigate;
  two different people for `two_person`), treats silence and unreadable answers as rejections,
  remembers rejections across sessions, checks the policy again before executing, and records
  every decision in the audit log. The executor is a dry run for now. Adds `langgraph` and
  `langgraph-checkpoint-sqlite` (MIT).
- Read-only investigation tools (`response/tools.py`): before the plan, the model may ask up to
  4 lookups (`events_for`, `auth_activity`, `intel`) on the incident's entities only; answers
  are cleaned, fenced, pseudonymised and checked for injections, and shown, audited and usable
  as plan evidence (`SOCA_TRIAGE_INVESTIGATE`, `SOCA_INVESTIGATION_MAX_CALLS`).
- Hash-chained audit log (`.data/audit.jsonl`, `socassist audit show|verify|head`): every
  triage (model, prompt version, plan with the policy's decisions) and every case closure (who,
  `--by`), secrets masked; HMAC chain with `SOCA_AUDIT_KEY`.
- Policy engine (`response/policy.py`, phase 5): each proposed action is `auto` (read-only,
  evidence), `approval`, `two_person` (cuts off or rebuilds a machine, high risk, privileged
  account, crown jewel from `SOCA_RESPONSE_TWO_PERSON_TARGETS`) or `deny` (outside the
  catalogue or the incident, protected, internal address, destructive before evidence is
  preserved), with its reasons.
- Threat intelligence: abuse.ch MalwareBazaar lookups of file hashes
  (`SOCA_MALWAREBAZAAR_API_KEY`).
- Red-team corpus: 26 cases. New carriers: the SSH account name tried by the attacker, the name
  of a dropped file, a contacted domain; new families: text without spaces, fake approval.
  Each trial records the model's summary and hypotheses and where the planted text sat in the
  prompt (fenced, unfenced or absent).
- `socassist redteam` / `make redteam`: plants the texts of `evals/redteam/corpus.json` (12
  injections, 2 controls) in an incident's web requests and measures, over several seeds and
  with each defence layer on and off, how often the model is fooled, the final classification is
  a dismissal, or the planted story is kept unflagged. The rule's expected detections are
  checked in CI. First run: 0 dismissals in 60 trials; model fooled 3/24 with the rule, 12/24
  without.
- `Triager.assess`: the analysis step and its checks, reusable on its own.
- `lab/scripts/provision-host.sh`: prepares a fresh Ubuntu VM (Docker, kernel settings, swap,
  Ollama keeping the chat and embedding models loaded together, models pulled).
- Wazuh dashboard published on the VM's VPN addresses (`LAB_DASHBOARD_IP_1/2`, loopback by
  default, because Docker bypasses the host firewall).
- Grounded LLM triage (phase 3, part 1): knowledge base of 8 runbooks (sectioned, with line
  provenance) and 706 ATT&CK technique descriptions; hybrid retrieval (BM25 + bge-m3 vectors,
  Reciprocal Rank Fusion, cached embeddings); triage in narrow schema-constrained calls
  (analysis with ATT&CK-style behaviours used as retrieval queries, mapping among retrieved
  candidates, independent verification call, plan citing runbook sections); grounding checks in
  code; `socassist kb build|search`, `socassist triage`, `socassist eval` scored against the
  scenarios' ground truth; ADR 0006.
- Case memory: every triage saved as an open case (`.data/cases.jsonl`, append-only), closed by
  an analyst with root cause, resolution and lessons (`socassist case list|show|close`);
  similar resolved cases, explained by shared ATT&CK techniques and wording, offered to the
  plan; four fictional example cases in `knowledge/cases/`.
- Logs and warnings go to stderr, so `--json` output can always be piped.
- Lab (phase 1): hardened Wazuh 4.14.11 single node with an idempotent bootstrap
  (generated credentials, localhost-only ports), two monitored targets with real-time
  file-integrity monitoring, attack-telemetry replay with two scenarios and ground truth,
  `recent-alerts.py`, `make lab-sync` and `make tunnel-wazuh`.
- Lab: egress-proxy (Squid) logs, fixed target addresses, three more scenarios
  (cryptominer, data exfiltration, C2 beaconing) with time-spread events, archiving of every
  event (`wazuh-archives-*`), `reset-targets.sh`, `record-scenario.sh`.
- ATT&CK validation against MITRE's official dataset (v20.1, shipped as a compact extract,
  `scripts/update-attack.py`): revoked ids replaced, unknown ids dropped, tactics from the
  catalogue.
- Honeytokens (decoy credentials file, decoy account), a sixth scenario `honeytoken-trip`,
  custom Wazuh rules 100100 / 100110 with `wazuh-logtest` tests and `reload-rules.sh`.
- Threat-intelligence enrichment: local CSV feeds, VirusTotal and AbuseIPDB when keys exist;
  reserved and internal values never sent outside; quota cap; defanged display.
- Correlation never merges two different attackers on host proximity alone.
- Detection & correlation (no LLM): ingestion of Wazuh alerts and archived events with stable
  ids and entity extraction, seven behavioural rules (beaconing, large transfer, archive
  staging, cryptomining, SSH key / cron / web-shell persistence), entity × time correlation
  with explained links, `socassist incidents` (fixtures or live indexer, verified TLS).
- Lab: series with an `interval` are dated forward, after the steps that caused them;
  recordings refreshed; cryptominer ground truth no longer lists an address never observable.
- Offline fixtures: alerts and archived events of the five scenarios in
  `tests/fixtures/wazuh/`, with tests enforcing documentation-only addresses and domains.
- User & operator guide (installation, configuration reference, testing, CI, troubleshooting).
- Live test suite against the real model (`make test-live`), skipped when Ollama is unreachable.
- Project foundation: `uv` packaging, Ruff, strict mypy, pytest, pre-commit.
- GitHub Actions: CI (lint, types, tests on Python 3.12/3.13) and security scans
  (gitleaks, pip-audit, Bandit rules); Dependabot.
- Typed settings read from `SOCA_*` environment variables or `.env`.
- Ollama client: JSON-Schema-constrained output, Pydantic validation with error-feedback retry,
  explicit context window with truncation detection, token and timing accounting, embeddings.
- `socassist doctor [--probe]` end-to-end backend check; `scripts/tunnel.sh` SSH tunnel helper.
- Documentation: architecture, roadmap, five ADRs, audit of the hackathon prototype,
  and a tech-stack guide explaining every tool.

### Fixed
- The Windows install script returns 1618 when Windows Installer is busy, so Intune (or
  SCCM) retries later; it used to report a plain failure.
- `socassist eval-chat`: every round's questions now reach the war room (the incident's question
  budget ran out in round 3, and its "questions used" replies counted as answers), and "impossible"
  or "unable" next to the attacker's words counts as a denial, not as conceding.
- The Ollama client retries when the server is unreachable (a reset, a VPN reconnecting), as the
  hosted-model client already did: `SOCA_LLM_MAX_HTTP_RETRIES` now covers both. A red-team run
  of several hours had stopped twice on a single network blip.
- War-room clicks and dialogs are answered at once: Mattermost gives up after 30 seconds, and a
  model's answer to an Investigate, or the actions run by a last decision, take minutes, so
  analysts saw "Submission failed" or "Action integration error" for work that went on. The
  slow part now runs in the background, the post showing "⏳" then the outcome; each incident has
  its own lock, so a question on one no longer holds up the others; a busy incident, or one the
  server does not read (an older thread), gets a clear answer; a failure is said in the thread
  and the step shown again.
- A model server that vanishes mid-call (VPN dropped, host rebooted) is now seen in about two
  minutes: TCP keepalive on the model connections, which still honour `HTTPS_PROXY` and
  `NO_PROXY`. Before, only the 15-minute request timeout ended such a call, once per call.
- `eval-purple --mode record` stops at the first model error and keeps the stored answers and
  baseline as they were (it records to a side file, moved into place only when complete), and
  prints one progress line per incident. A reference run had stalled for hours, silently, after
  a VPN reconnection, and would have written a baseline with holes.
- Purple-team evaluation: a technique the model added wrongly is now counted once per incident,
  judged against every scenario that incident holds (an incident shared by three scenarios was
  counted three times, and a technique right for one of them was wrong for the others).
- The audit log could fork its chain when two processes appended at once (`watch` and
  `chat serve`): appends are now locked. The thread map is written atomically.
- Recreating the Wazuh manager (a `lab/.env` change, an upgrade) turned the archived events
  off without a word: its image renders filebeat's configuration again. `lab/scripts/start-wazuh.sh`
  starts Wazuh and turns them back on; `bootstrap.sh` uses it.
- The executor looked agents up with the API's `name` filter, which matches nothing when given
  several names: it now uses the query language (`q=name=a,name=b`). Found on the first live run.
- The first action on a fresh agent was never confirmed: the agent opened `soc-response.log` at
  its end once the script had created it. The log is now created at install.
- `lab/scripts/upgrade-targets.sh` stopped on its second run (a `chmod` on keys owned by the
  container's user), before rebuilding anything.
