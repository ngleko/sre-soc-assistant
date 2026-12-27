# Deploying and operating socassist in a company

From an existing Wazuh to a SOC assistant in production: what to prepare, how to install it as a
service, how to roll it out without risk, and how to run it day to day. Every value below
(paths, names, addresses) is an example to adapt; nothing here assumes the authors' lab. How the
parts work is in [architecture.md](architecture.md); every setting is in the
[user guide, section 4](user-guide.md#4-configuration-reference).

> **Status.** socassist runs in a lab and on a real Internet-facing server's logs. Phase 8
> (production hardening) has given it a production mode, the retention of personal data and
> access requests, health checks, JSON logs, TLS on every link and a container image; what is
> left (the workstation agent, a published release) is in the [roadmap](roadmap.md). This guide
> says where a deployment must fill a gap itself.

## 1. What you deploy

| Component | Role | Required |
|---|---|---|
| **Wazuh** (manager, indexer, agents) | collects and indexes the logs, runs the actions | yes: your SIEM |
| **socassist** | `watch` (continuous detection and triage) and `chat serve` (war-room callbacks) as services; the `socassist` CLI for analysts | yes |
| **Chat model server** | Ollama, vLLM, or any OpenAI-compatible endpoint | yes |
| **bge-m3 on Ollama** | semantic search over runbooks and ATT&CK | recommended (keyword search alone works) |
| **Mattermost** | the war room: one thread per incident, buttons, questions | recommended (the CLI alone works) |

Three decisions shape the rest:

1. **Where the model runs.** On a server of yours (Ollama or vLLM): the logs never leave.
   A hosted API: faster to start, but prompts leave the company (pseudonymised by default,
   `SOCA_LLM_PSEUDONYMISE`); check that your data-protection officer and your contracts allow
   it. Measure any model on your own data before trusting it (`make eval`, `make eval-purple`).
2. **Whether socassist may act.** Start with the dry-run executor (default): every decision is
   recorded, nothing changes. Turn on Wazuh Active Response only after a pilot (section 8).
3. **Which hosts are crown jewels and which must never be touched** (two-person targets,
   protected targets): decide them with the system owners before going live.

## 2. Sizing

| Model setup | Hardware | Time per triage | Notes |
|---|---|---|---|
| qwen3.5:35b on CPU (Ollama) | 32 GB RAM, 8+ cores | 2–6 min | what the lab runs; enough for a handful of incidents per hour |
| A ~30 B model on one GPU | 24 GB VRAM | 10–40 s | the comfortable choice for a team |
| Hosted API | none | 10–60 s | network egress to the provider; costs per token |

`SOCA_WATCH_MAX_TRIAGES_PER_HOUR` caps the model time `watch` may take: at 5 minutes per
triage on CPU, 6 per hour is already half the machine. socassist itself is light (a few hundred
MB of RAM); the data directory grows with the audit log and cases (kilobytes per incident).

## 3. Network flows

Nothing is published on the Internet. Open only these flows, in this direction:

| From | To | Port | Purpose |
|---|---|---|---|
| agents | Wazuh manager | 1514/tcp | events (1515 only while enrolling, or copy the keys by hand) |
| socassist | Wazuh indexer | 9200/tcp (TLS) | read alerts and archived events |
| socassist | Wazuh manager API | 55000/tcp (TLS) | run approved actions (only if the executor is on) |
| socassist | model server | 11434/tcp, or 443 | chat and embeddings |
| socassist | Mattermost | 443 or 8065 | post threads, read questions (websocket) |
| Mattermost | socassist `chat serve` | 8090/tcp (`SOCA_CHAT_PORT`) | button calls; accepted only from `SOCA_CHAT_MATTERMOST_ADDRESS` |
| socassist | VirusTotal, AbuseIPDB, MalwareBazaar | 443 | optional; internal and trusted indicators are never sent |
| Mattermost | your SMTP relay; a push proxy | 587 or 25; 443 | optional: notifications for people away from the war room (section 7.2) |

`chat serve` listens on `SOCA_CHAT_LISTEN`: bind it to the interface Mattermost reaches, never
`0.0.0.0` on a host exposed to other networks. Buttons are HMAC-signed, and calls from any other
address are refused, but the port should not be reachable in the first place.

## 4. Prepare Wazuh

1. **Archive every event.** Behavioural rules read the events no Wazuh rule matched: set
   `<logall_json>yes</logall_json>` in the manager's `ossec.conf` and turn on the archives in
   Filebeat (`archives: enabled: true`). Without them, `socassist` warns that it sees alerts
   only. On a Docker deployment, recreating the manager resets Filebeat: check it afterwards
   (the lab's `lab/scripts/start-wazuh.sh` shows how).
2. **A read-only indexer account** on `wazuh-alerts-*` and `wazuh-archives-*` only:
   `lab/scripts/create-indexer-reader.sh` creates it (adapt the address); never let socassist
   read with the admin account (it warns if it does).
3. **The custom rules** of `lab/wazuh/config/wazuh_cluster/local_rules.xml`: decoy file read
   (100100), cron run from a hidden folder (100110), and the executor's confirmations
   (100200/100201). Load them with your usual rule review.
4. **Honeytokens** (strongly recommended): a decoy account and a decoy file nobody legitimate
   uses (`SOCA_HONEYTOKEN_USERS`, `SOCA_HONEYTOKEN_FILES`). They are the alerts with no false
   positive, and no organisation-context entry can ever hide them.
5. **For the executor only** (later, section 8): the `soc-response` active-response script on
   the agents it may act on ([active-response.md](active-response.md)), and an API account
   scoped to exactly those agents. With Ansible, the scope is the inventory
   (`socassist_executor_scope: true` on each such agent, [deploy/ansible](../deploy/ansible/README.md#4-install-socassist)),
   applied with the administrator's credential from the vault; by hand, in a lab,
   `lab/scripts/create-api-user.sh 003 007 …` on the manager. Never type the Wazuh
   administrator's password on socassist's server: it reads attacker-controlled data. Leave out
   the SIEM, the VPN and jump hosts, the analysts' machines: the executor cannot reach an agent
   outside its scope, whatever is approved. `soca agents list` shows the scope as the API gives
   it to socassist, and whether each host accepts active response.

## 5. Prepare the model server

With Ollama (one server, CPU or GPU):

```bash
curl -fsSL https://ollama.com/install.sh | sh          # or your distribution's package
sudo systemctl edit ollama   # Environment="OLLAMA_HOST=<private address>:11434"
ollama pull qwen3.5:35b && ollama pull bge-m3
```

Bind Ollama to a private address only: it has no authentication. With vLLM or a hosted API,
use the OpenAI-compatible settings (`SOCA_LLM_PROVIDER=openai`, `SOCA_LLM_BASE_URL`,
`SOCA_LLM_API_KEY`); embeddings still come from Ollama, or retrieval falls back to keywords.
Choosing and measuring a model: [user guide, "Choosing the chat model"](user-guide.md#choosing-the-chat-model).

## 6. Install socassist as a service

A dedicated account, the code at a released version in `/opt/socassist` (it is also
`SOCA_HOME`: runbooks and the knowledge manifest live there), data in `/var/lib/socassist`,
settings in `/etc/socassist`.

```bash
sudo useradd --system --home /var/lib/socassist --shell /usr/sbin/nologin socassist
sudo git clone --branch <release tag> <repository URL> /opt/socassist
cd /opt/socassist
sudo uv sync --frozen --no-dev            # the locked dependencies, in /opt/socassist/.venv
sudo install -d -m 750 -o root -g socassist /etc/socassist
sudo install -m 640 -o root -g socassist .env.example /etc/socassist/socassist.env
echo 'SOCA_MODE=production' | sudo tee -a /etc/socassist/socassist.env  # first: see below
sudo ln -s /etc/socassist/socassist.env /opt/socassist/.env   # socassist reads SOCA_HOME/.env
sudoedit /etc/socassist/socassist.env     # model, Wazuh, Mattermost, networks: section 7
                                          # and SOCA_DATA_DIR=/var/lib/socassist
```

**Production mode is switched on first, before anything else is configured.** socassist reads
`SOCA_MODE` like every setting (an environment variable, else the `.env` file of `SOCA_HOME`)
and, if it is missing, assumes `lab`: the forgiving mode of a developer's clone. Writing
`SOCA_MODE=production` at the very start means that, from then on, every service and command
refuses real data until the checks of section 7 pass: a setting forgotten during configuration
shows up as a refusal, not as a hidden risk. `soca doctor` shows the mode on its "Mode" row, and
what is still missing.

Only root writes the settings; only the service account reads them (they hold secrets).
Analysts and leads run the CLI as that account, with the same settings as the services:

```bash
alias soca='sudo -u socassist SOCA_HOME=/opt/socassist /opt/socassist/.venv/bin/socassist'
soca doctor
```

`uv` must be installed first ([docs.astral.sh/uv](https://docs.astral.sh/uv/)). The code stays
owned by root and read-only for the service: the units below forbid writing anywhere but the
data directory.

**Seal the knowledge base after reviewing it.** Runbooks are pasted into the model's prompt and
cited by the plans: read `knowledge/runbooks/`, adapt them to your procedures, then

```bash
sudo SOCA_HOME=/opt/socassist /opt/socassist/.venv/bin/socassist kb seal
# prints a digest: pin it in /etc/socassist/socassist.env as SOCA_KB_MANIFEST_SHA256=<digest>
soca kb build              # embeddings, cached in the data directory
soca doctor --probe        # model reachable, answers in the schema
```

The seal is written next to the runbooks, in `/opt/socassist/knowledge/`, by root: the service
can read it, not change it.

## 7. Configure

The file `/etc/socassist/socassist.env` holds every setting ([.env.example](../.env.example)
documents each one). The ones a company must decide:

| Setting | Decide |
|---|---|
| `SOCA_INTERNAL_NETWORKS` | your address plan: never blocked, never sent out |
| `SOCA_TRUSTED_SOURCES` | administrators' public addresses, bastions, VPN exits: never an attacker |
| `SOCA_CONTEXT_FILE` (+ `SOCA_CONTEXT_SHA256`) | the organisation context: section 7.1 |
| `SOCA_WAZUH_INDEXER_*`, `SOCA_WAZUH_CA_CERT` | the read-only account and the indexer's CA |
| `SOCA_WATCH_MIN_SEVERITY`, `SOCA_WATCH_MAX_TRIAGES_PER_HOUR` | what reaches the war room unattended; the model budget |
| `SOCA_TRIAGE_DISMISS_MAX_SEVERITY` | the highest severity the model may call a false positive (default `medium`) |
| `SOCA_RESPONSE_TWO_PERSON_TARGETS`, `SOCA_RESPONSE_PROTECTED_TARGETS` | crown jewels; never-touch systems |
| `SOCA_AUDIT_KEY` | HMAC key of the audit chain, generated once (`openssl rand -hex 32`), kept also outside this server |
| `SOCA_CHAT_*` | war room: URL, bot token, action key, listen address, Mattermost's address |
| `SOCA_NIS2_ENTITY` | whether your organisation is an essential or important entity under NIS2 |
| `SOCA_LLM_PSEUDONYMISE` | keep `on` for any hosted model |
| `SOCA_RETENTION_DAYS`, `SOCA_AUDIT_RETENTION_DAYS` | how long incidents, then audit entries, are kept: section 9, "Personal data" |
| `SOCA_MODE` | `production` on real data: next section |

### Production mode

With `SOCA_MODE=production`, every command that triages, decides, acts or writes a report
refuses to start (exit code 2, the reasons listed) until the deployment is fit for real data:

| Check | Why |
|---|---|
| `SOCA_AUDIT_KEY` set, 32 characters or more | without it, whoever can write the audit log can rewrite it unnoticed |
| `SOCA_WAZUH_INDEXER_USER` is not `admin` | a bug or a compromise of socassist must not be able to delete evidence |
| the data directory is closed to other users (`o-rwx`) | it holds the audit log, cases and reports: personal data |
| the model is local (loopback or private address), or `SOCA_LLM_PSEUDONYMISE=on` | real accounts and addresses must not reach a provider in clear |
| `SOCA_RETENTION_DAYS` is set | the data names people: the GDPR wants a retention period |
| `SOCA_WAZUH_INDEXER_URL`, `SOCA_CHAT_URL`, `SOCA_CHAT_CALLBACK_URL` are `https://` (loopback excepted), and the TLS key is closed to other accounts | passwords, the bot's token, the decisions and the analysts' questions must not cross the network in clear |

`socassist doctor`, `audit`, `incidents` and `version` still run, so that you can see what is
wrong. Production also changes **who** the audit log names: the operating-system account, and
under `sudo -u socassist` the person who ran sudo (`SUDO_USER`); `--by` is refused, since anyone
could type any name. In the war room, the name always comes from Mattermost's session.

### 7.1 The organisation context

Without it, ordinary work (backups, releases, administrators' sessions) reaches the war room:
the lab measured four benign activities out of four. Write the file with the teams who own the
jobs ([lab/context/organisation.yaml](../lab/context/organisation.yaml) is a commented example,
[ADR 0013](adr/0013-organisation-context.md) the rules), keep it out of the repository
(`/etc/socassist/organisation.yaml`), review every change like code, then:

```bash
sudo chown root:socassist /etc/socassist/organisation.yaml
sudo chmod 640 /etc/socassist/organisation.yaml
sudo SOCA_HOME=/opt/socassist /opt/socassist/.venv/bin/socassist context seal \
  /etc/socassist/organisation.yaml                # prints a digest
# socassist.env: SOCA_CONTEXT_FILE=/etc/socassist/organisation.yaml, SOCA_CONTEXT_SHA256=<digest>
soca context check --since now-30d                # sealed? what each entry covered
```

Keep entries narrow (an account, its hosts, its source networks, its exact commands or paths,
its hours) and give each a review date: an entry is a place an attacker can hide.

### 7.2 The war room

Use your Mattermost, or the lab's (`make chat-up`, [war-room.md](war-room.md)). You need a bot
account and its token, a team, an incident channel, a private leads channel (members may give a
two-person action its second approval and take regulatory decisions), and an action key shared
by the bot integration and `SOCA_CHAT_ACTION_KEY` (at least 16 random characters). Set
`SOCA_CHAT_CALLBACK_URL` to the address Mattermost reaches `chat serve` at, and
`SOCA_CHAT_MATTERMOST_ADDRESS` to the only address it calls from.

**Notifications for people away from the war room.** A serious incident mentions
`SOCA_CHAT_NOTIFY` (default `@channel`, from `SOCA_CHAT_NOTIFY_MIN_SEVERITY=high`); Mattermost
does the rest:

* **E-mail**: System Console > Environment > SMTP (your relay, TLS, an account allowed to send)
  and > Site Configuration > Notifications > *Send email notifications*. People receive it when
  they are offline or away; turn *email batching* off for an incident channel.
* **Phones**: the Mattermost app, with *Send push notifications* on. The notification goes
  through a push proxy: Mattermost's own service on the Internet, or a proxy you host. Choose
  *generic* contents if even the incident id must not leave.
* **On call**: list the people on duty (`SOCA_CHAT_NOTIFY=["@alice","@bob"]`) instead of the
  whole channel, or point a paging tool (PagerDuty, Opsgenie) at a Mattermost outgoing webhook.

The mention is the only text a notification carries out of Mattermost: the incident id, its
severity and a link, nothing from the logs.

**Encrypt Mattermost's calls to socassist.** Every click and dialog is a call from Mattermost to
`chat serve`: who approved what, and the analysts' questions. The buttons are signed, so a call
cannot be forged, but over plain HTTP anyone on the path can read it. In production the
callback URL must be `https://` (the check above). Two ways:

* **chat serve speaks HTTPS itself.** Get a certificate for the name in the callback URL from
  your internal CA (or ACME), then:

  ```bash
  sudo install -d -m 750 -o root -g socassist /etc/socassist/tls
  sudo install -m 644 -o root -g socassist chat.pem /etc/socassist/tls/chat.pem  # with its chain
  sudo install -m 640 -o root -g socassist chat.key /etc/socassist/tls/chat.key
  ```

  ```ini
  SOCA_CHAT_TLS_CERT=/etc/socassist/tls/chat.pem
  SOCA_CHAT_TLS_KEY=/etc/socassist/tls/chat.key
  SOCA_CHAT_CALLBACK_URL=https://soc-assistant.example.internal:8090
  ```

  It accepts TLS 1.2 and 1.3 only, with forward-secret, authenticated ciphers (ECDHE with
  AES-GCM or ChaCha20). It reads the certificate at start-up: restart `socassist-chat` after
  each renewal (certbot's `--deploy-hook`, or your PKI's equivalent).
* **A TLS proxy in front** (nginx, HAProxy, your load balancer): it holds the certificate,
  forwards to `chat serve` on loopback, and the callback URL is the proxy's `https://` address.
  `SOCA_CHAT_MATTERMOST_ADDRESS` is then the proxy's address, since the calls come from it: let
  the proxy accept Mattermost's address only.

Either way, **Mattermost must trust the certificate**: with an internal CA, add the CA to the
Mattermost server's system trust store (`/usr/local/share/ca-certificates/` and
`update-ca-certificates`; in a container, mount it and point `SSL_CERT_FILE` at it). Leave
*Enable Insecure Outgoing Connections* off: it would accept any certificate, an attacker's too.
The callback host stays in *Allow untrusted internal connections* if it is a private address.
The bot's own connection to Mattermost (`SOCA_CHAT_URL`, with its token) is `https://` as well.
The lab keeps plain HTTP: Mattermost and `chat serve` talk over a bridge on one machine.

## 8. Run it

```bash
sudo cp /opt/socassist/deploy/systemd/socassist-{watch,chat,purge}.service \
        /opt/socassist/deploy/systemd/socassist-purge.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now socassist-watch socassist-chat socassist-purge.timer
journalctl -u socassist-watch -f -o cat | jq .     # JSON lines: see "Logs", section 9
```

The units ([deploy/systemd/](../deploy/systemd/)) run as `socassist`, with a read-only system,
the data directory as the only writable place, no capabilities and a system-call filter
(`systemd-analyze security` rates them 1.6, "OK"). `watch` refuses to start if the knowledge
base no longer matches its manifest; it stops cleanly on `systemctl stop` and resumes from its
cursor. `chat serve` is stopped with SIGINT, so that it never cuts an audit write. The timer runs
`socassist purge --yes` once a day, without network access (section 9, "Personal data").

### Or in containers

The same three services, from one image, for a host that runs containers rather than systemd
units ([Dockerfile](../Dockerfile), [deploy/compose/](../deploy/compose/docker-compose.yml)):

```bash
git checkout <release tag> && make image             # docker build -t socassist:latest .
sudo docker compose -f deploy/compose/docker-compose.yml up -d
sudo docker compose -f deploy/compose/docker-compose.yml ps     # "healthy" after a minute or two
```

| The image | |
|---|---|
| base | `python:3.12-slim-bookworm` and `uv`, pinned by digest; Dependabot proposes the updates |
| contents | the locked dependencies, the code, the runbooks with their seal: no settings, no data, no tests |
| account | `socassist`, uid 10001, unprivileged; the data volume `/var/lib/socassist` is mode 700 |
| defaults | `SOCA_MODE=production`: with no settings it refuses real data and lists what is missing; `SOCA_LOG_FORMAT=json` |
| health | `HEALTHCHECK` runs `socassist health -s $SOCA_SERVICE`: a service that stopped beating is unhealthy; a degraded one (the indexer down) stays healthy, since a restart would not fix it, and your monitoring sees it through `health` |

The compose file runs `watch`, `chat serve` and a daily `purge` with a read-only root, no
capabilities, `no-new-privileges`, one shared data volume and one settings file
(`SOCASSIST_ENV_FILE`, default `/etc/socassist/socassist.env`, the same as section 7). Three
points differ from systemd:

* **The settings file** is read by Docker and passed as environment: keep it mode 600 or 640
  root-owned; anyone allowed to run `docker` can read it anyway (`docker inspect`), so `docker`
  access is administrator access.
* **Mattermost's address.** `chat serve` checks where each call comes from. Join Mattermost's
  network (`SOCASSIST_WAR_ROOM_NETWORK`, default `mattermost`) rather than publishing the port:
  through a published port, Docker's proxy can make every call come from its own gateway. Set
  `SOCA_CHAT_MATTERMOST_ADDRESS` to Mattermost's address on that network (fix it in Mattermost's
  compose file, as the lab does) and `SOCA_CHAT_CALLBACK_URL` to this service's name there.
* **The runbooks** in the image are the project's. Seal your reviewed copy, then mount it
  read-only over `/opt/socassist/knowledge` (the commented line of the compose file):

  ```bash
  sudo docker run --rm -v /etc/socassist/knowledge:/opt/socassist/knowledge socassist kb seal
  # pin the digest it prints as SOCA_KB_MANIFEST_SHA256 in the settings file
  ```

#### Verify a release

Each release (`vX.Y.Z`) is built by `.github/workflows/release.yml` from a tagged commit of
`main`, tested, scanned, and published only after a maintainer approves it. It ships the image
on `ghcr.io/<owner>/<repo>`, the wheel and sdist, SBOMs (CycloneDX and SPDX) and `SHA256SUMS`.
Everything is signed without a long-lived key: the signature names the workflow, the
repository and the tag, through Sigstore (public transparency log) and GitHub's build
provenance. Check before you run, and deploy by digest, never by tag:

```bash
IMAGE=ghcr.io/<owner>/<repo>@sha256:<digest from the release notes>
ID='^https://github.com/<owner>/<repo>/\.github/workflows/release\.yml@refs/tags/v'
ISSUER=https://token.actions.githubusercontent.com

cosign verify "$IMAGE" --certificate-identity-regexp "$ID" --certificate-oidc-issuer "$ISSUER"
cosign verify-attestation "$IMAGE" --type cyclonedx \
  --certificate-identity-regexp "$ID" --certificate-oidc-issuer "$ISSUER"   # the signed SBOM
gh attestation verify "oci://$IMAGE" --repo <owner>/<repo>               # build provenance

# The release files: the checksums are signed, the files match the checksums.
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp "$ID" --certificate-oidc-issuer "$ISSUER"
sha256sum -c SHA256SUMS --ignore-missing
```

A signature that does not verify, or names another workflow or repository, means the file is
not the project's release: do not run it.

Run the CLI the same way: `sudo docker compose -f deploy/compose/docker-compose.yml exec chat
socassist doctor` (or `audit verify`, `subject export …`). In production its identity is the
container's account: decide in the war room, where Mattermost names who decides.

### Roll out in three stages

1. **Shadow** (two weeks or more): `SOCA_RESPONSE_EXECUTOR=dry_run` (the default), the war room open to the
   SOC. Analysts decide every step as if it were real; nothing changes on the hosts. Watch what
   reaches the war room, close cases with root causes, fix the organisation context where
   routine work shows up, measure (`make eval-purple` on your model, and the real false
   positives counted from closed cases).
2. **Containment on a few agents**: the executor on, its API account scoped to a handful of
   agents whose owners agreed, crown jewels as two-person targets, the SIEM and jump hosts as
   protected targets.
3. **Wider scope**, agent by agent, with the system owners.

## 9. Operate

| When | What | How |
|---|---|---|
| continuously | the services are up and well | your monitoring runs `soca health` (below); a failing cycle backs off up to 10 min and logs why in `journalctl` |
| daily | the war room: decide, ask, close | [user guide, section 6](user-guide.md#6-using-the-cli) |
| weekly | the audit chain is intact, and its head written elsewhere | `soca audit verify`; `soca audit head` into a ticket |
| weekly | what each routine entry covered; expired entries | `soca context check --since now-7d`; `soca doctor` |
| monthly | the model still triages as well | `make eval-purple` (and `make eval`) on the deployed model |
| each release | upgrade | below |

**Monitoring.** `systemctl status` tells whether a process runs, not whether it works: a
`watch` that cannot reach the indexer is "active (running)" and sees nothing. So each service
writes a heartbeat at every round (`health/watch.json`, `health/chat.json` in the data
directory: when, when the next is due, what is failing), and `socassist health` judges them:

```text
$ soca health
WARNING - watch degraded: indexer unreachable: connection refused, last fine 0:12:40 ago; chat ok: beat 21 s ago
```

| Status | Meaning | Exit code |
|---|---|---:|
| `ok` | beat recently, nothing failing | 0 |
| `degraded` | alive, but the indexer, the war room or a round is failing | 1 |
| `stale` | no beat for three intervals: hung, or killed | 2 |
| `stopped` | stopped cleanly (an upgrade, a `systemctl stop`) | 2 |
| `missing` | never reported, or `--service` names one that never ran | 2 |

The exit codes are the Nagios plugin convention, run as-is by Nagios, Icinga, Zabbix, Centreon
and Checkmk; `--json` gives the same for anything else. Name the services you expect, so that one
that never started is an alert too: `soca health -s watch -s chat`. The data directory is
readable by the service account only, so give your monitoring agent that one command and
nothing more, in `/etc/sudoers.d/socassist-health` (`visudo -f` checks it):

```text
nagios ALL=(socassist) NOPASSWD: /opt/socassist/.venv/bin/socassist health *
```

The check then runs `sudo -u socassist SOCA_HOME=/opt/socassist /opt/socassist/.venv/bin/socassist
health -s watch -s chat` (with `Defaults env_keep += "SOCA_HOME"`, or `SOCA_HOME` set in the
service's environment file). It works in production mode on a deployment that is not yet fit,
like `doctor`. The callback server also answers `GET /healthz` with `{"status": "ok"}`, for a
load balancer or a container runtime: alive, nothing more.

**Logs.** The units set `SOCA_LOG_FORMAT=json`: every line in the journal is one JSON object,

```json
{"time": "2026-12-19T04:38:31.993+00:00", "level": "warning", "logger": "soc_assistant.watch",
 "message": "indexer unreachable (… Connection refused); retry in 120 s",
 "event": "watch.indexer", "retry_s": 120.0}
```

with an `event` name to filter on (`watch.cycle` with its counts `read`, `new`, `triaged`,
`queued`…, `watch.problem`, `watch.indexer`, `watch.failed`, `chat.clocks`) and `exception`
with the traceback. Ship the journal with your usual collector (the Wazuh agent, Filebeat,
Fluent Bit, Vector…) into the SIEM: socassist's own failures then raise alerts there like any
other system's, and a JSON decoder needs no custom parsing. A line break inside a message is
escaped, so a value an attacker chose cannot forge a log line. The logs carry counts, ids and
errors, not log content; the decisions are in the audit log, not here.

**When the model server is down**, detection and correlation continue: `watch` keeps the
incidents in its queue and triages them when the model answers again. A server that disappears
mid-call is noticed within about two minutes (TCP keepalive). **When the indexer is down**,
`watch` backs off and retries; nothing is lost, the cursor waits. **When Mattermost is down**,
threads are posted at the next cycle.

**Upgrade.** Read the [CHANGELOG](../CHANGELOG.md), then:

```bash
cd /opt/socassist && sudo git fetch --tags && sudo git checkout <new tag>
sudo uv sync --frozen --no-dev
soca kb verify                                 # a changed runbook needs a review and a new seal
sudo systemctl restart socassist-watch socassist-chat
```

**Back up** the data directory (`/var/lib/socassist`: audit log, cases, response sessions,
watch state, thread map) with your usual tooling, and `/etc/socassist` separately (it holds
secrets). The audit log is evidence: keep its copies read-only.

**Personal data.** The data directory holds account names, addresses and analysts' decisions:
it is personal data under the GDPR, to keep no longer than needed. Decide two periods with your
DPO:

* `SOCA_RETENTION_DAYS` (required in production): an incident whose last activity (an audit
  entry, its case opened or closed, its snapshot) is older loses everything socassist keeps
  about it, at once: case, report, response session, watch snapshot and tracking, thread map.
  Evaluation outputs older than the period go too.
* `SOCA_AUDIT_RETENTION_DAYS` (optional, often longer: it is the evidence of what was decided):
  the oldest audit entries are replaced by one **anchor** that keeps the chain verifiable (the
  next entry still follows it) and says how many were removed and until when, signed with
  `SOCA_AUDIT_KEY`. Unset, the audit log is kept.

```bash
soca purge          # what would go, nothing deleted
soca purge --yes    # what the daily timer runs; the audit log records the counts
```

**A person asks what you keep about them** (GDPR art. 15): `soca subject export <account,
address, e-mail or name>` searches every store (audit log, as author or named; cases; reports;
snapshots; response sessions), whole words only, and writes the DPO a Markdown file of mode 600
under `exports/`, purged like the rest. The audit log records the request with the person as a
digest only. Erasure on request is not offered: the audit log is evidence; its retention period
is how its personal data ends.

Archive what you must keep longer (a case under legal hold) before the purge reaches it. Two
stores are outside socassist and need their own setting: **Mattermost** keeps the threads (its
data retention policy, or delete old threads), and **Wazuh** keeps the events (an index
lifecycle policy on `wazuh-alerts-*` and `wazuh-archives-*`). Evidence archives collected on
hosts have their own rules ([active-response.md](active-response.md)).

## 10. Security checklist

- [ ] Ollama, the indexer, the manager API and `chat serve` are reachable only from the hosts
      that need them; nothing is published on the Internet.
- [ ] socassist reads Wazuh with the read-only account, acts with the scoped API account.
- [ ] `/etc/socassist` is `750 root:socassist`, its files `640`: only root writes them, only the
      service account reads them; secrets exist nowhere else on disk.
- [ ] `SOCA_MODE=production`, and `socassist doctor` shows it fit for real data.
- [ ] `SOCA_AUDIT_KEY` is set and stored outside this server; the audit head is recorded weekly.
- [ ] The knowledge base and the organisation context are reviewed, sealed, and their digests
      pinned in the env file.
- [ ] Two-person and protected targets are agreed with system owners.
- [ ] Hosted model only with pseudonymisation on and the DPO's agreement.
- [ ] Honeytokens are planted and their alerts tested.
- [ ] The executor stays dry-run until the shadow stage is reviewed.
- [ ] Retention periods are decided with the DPO (`SOCA_RETENTION_DAYS`, and
      `SOCA_AUDIT_RETENTION_DAYS`), the purge timer is enabled, and Mattermost and Wazuh have
      theirs.

## 11. Remove

```bash
sudo systemctl disable --now socassist-watch socassist-chat socassist-purge.timer
sudo rm /etc/systemd/system/socassist-{watch,chat,purge}.service \
        /etc/systemd/system/socassist-purge.timer && sudo systemctl daemon-reload
```

Then archive the audit log and cases per your retention policy before deleting
`/var/lib/socassist`, `/etc/socassist`, `/opt/socassist` and the `socassist` account; remove
the API and indexer accounts from Wazuh, and the bot from Mattermost.
