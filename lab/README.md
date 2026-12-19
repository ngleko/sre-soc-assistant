# SOC lab

A small, self-contained security lab that runs on any Docker host (this machine or a server):

| Component | What it is |
|---|---|
| `wazuh/` | Wazuh 4.14.11 single node (manager, indexer, dashboard), hardened: ports on localhost or on the private addresses you choose only, generated credentials, 1 GB indexer heap. **Every event is archived**, not only alerts |
| `targets/` | Monitored hosts `srv-ssh-01` (172.30.0.11) and `srv-web-01` (172.30.0.12), each with a Wazuh agent: SSH/syslog, nginx and egress-proxy (Squid) logs, real-time file-integrity monitoring. No published port |
| `replay/` | Attack **telemetry replay**: six scenarios of realistic, timestamped log lines and inert file changes, written where the agents look, each with its ground truth |
| `wazuh/config/wazuh_cluster/local_rules.xml` | Two **custom Wazuh rules** (honeytoken account, cron job from a hidden directory), with expected results in `wazuh/rules-tests.tsv` |
| `intel/lab-feed.csv` | A small, fictional threat-intelligence feed (documentation addresses and `.example` domains only) |
| `scripts/` | `provision-host.sh` (prepare a fresh Ubuntu host) · `bootstrap.sh` (idempotent setup) · `prepare-runtime.sh` (directories + honeytokens) · `reset-targets.sh` (clean state, archives the old one) · `recent-alerts.py` (alerts or events in a time window) · `record-scenario.sh` (replay + record as offline fixtures) · `create-indexer-reader.sh` (the assistant's read-only indexer account; `make wazuh-reader` runs it and fills `.env`) · `reload-rules.sh` (custom rules and manager configuration) / `test-rules.sh` |

```mermaid
flowchart LR
    RP["replay/replay.py<br/>scenario JSON"] -->|log lines · file changes| RT["runtime/&lt;host&gt;/<br/>(bind mounts)"]
    RT --> A1["srv-ssh-01<br/>Wazuh agent"] & A2["srv-web-01<br/>Wazuh agent"]
    A1 & A2 -->|1514/tcp, soclab network| M["Wazuh manager<br/>decoders · rules · ATT&CK"]
    M -->|alerts| IA[("wazuh-alerts-*")]
    M -->|every event| IE[("wazuh-archives-*")]
    IA --> D["Dashboard<br/>VPN :443 · 127.0.0.1:8443"]
    IA & IE --> AS["recent-alerts.py · recordings<br/>(later: the assistant)"]
```

## Why replay instead of live attack tools

The assistant consumes **SIEM data**, so what matters is that Wazuh sees exactly what it would see
during a real intrusion: the same log formats, the same timing, the same file changes. Replaying
telemetry gives that while being deterministic (same input, same alerts: ideal for evaluation),
fast and safe: nothing is attacked, external addresses come from the documentation ranges
(RFC 5737), domains use the reserved `.example` TLD (RFC 2606), and dropped files are inert
markers. A unit test enforces these conventions on every scenario.

Events spread over time (a beacon every minute for twenty minutes) are replayed in seconds but
carry spaced timestamps (`interval` and `jitter` in the scenario file), dated forward from the
moment the step runs so they always follow the steps that caused them.

## Why archive every event

Rules only fire on what they know. In the recordings below, the twenty beacons to the C2 domain
and the 341 MB upload to a file-sharing site raise **no alert at all**: they exist only as
ordinary proxy events. The manager therefore writes every event (`logall_json`) and filebeat
indexes them into `wazuh-archives-*`, so the assistant can find what the rules miss.

## Quick start

```bash
# on a remote host only: make lab-sync from your machine (SOCA_VM_SSH=user@host; secrets are
# never copied), then ssh there; on this machine, simply cd lab
cd ~/sre-soc-assistant/lab
scripts/provision-host.sh         # once per new Ubuntu host: Docker, kernel settings, swap, Ollama models
# first bootstrap: the dashboard listens on loopback only, unless you list up to two private
# addresses of the host to publish it on (a LAN or VPN interface: ip -4 -br addr)
LAB_DASHBOARD_IP_1=<private-ip> scripts/bootstrap.sh
replay/replay.py --list
replay/replay.py ssh-bruteforce-ato
scripts/recent-alerts.py --minutes 10             # alerts
scripts/recent-alerts.py --minutes 10 --events    # every archived event
```

Dashboard: open `https://<private-ip>` (one of the addresses above), <https://localhost:8443>
on the lab host, or run `make tunnel-wazuh` from your machine and open <https://localhost:8443>.
Sign in as `admin` with `WAZUH_INDEXER_PASSWORD` from `lab/.env` (git-ignored). The browser
warns about the self-signed certificate: expected.

The addresses come from `LAB_DASHBOARD_IP_1/2` in `lab/.env`. Docker bypasses the host firewall
for published ports, so the bind address is what keeps the dashboard off the host's LAN; unset,
they default to loopback addresses.

## Scenarios and what Wazuh sees

Recorded on 2026-12-07 from a clean state, back to back in this order, with Wazuh's stock
rules and the two custom rules:

| Scenario | Ground truth (ATT&CK) | Alerts | Events | Detected by Wazuh | Missed by Wazuh |
|---|---|---:|---:|---|---|
| `ssh-bruteforce-ato` | T1110.001 T1078 T1098.004 T1560.001 | 21 | 21 | brute force 5712 (L10), **failures then success 40112 (L12)**, `authorized_keys` added 554, sudo 5402 | the staging archive as such |
| `cryptominer` | T1078 T1098.004 T1036.005 T1053.003 T1496 | 17 | 17 | crontab changed 2832, binary added 554, 12× proxy denials 35005, 40112 again, **cron from hidden dir 100110** | that it is mining |
| `data-exfiltration` | T1078 T1548.003 T1560.001 T1567.002 | 4 | 6 | sudo 5402, marker added 554 | **the 341 MB upload** |
| `web-sqli-webshell` | T1190 T1505.003 | 3 | 7 | web attack returned 200 31106 (T1190), file added 554 | the prompt injection in the User-Agent |
| `c2-beaconing` | T1105 T1053.003 T1071.001 | 4 | 24 | crontab edited 2834/2832, implant added 554, **cron from hidden dir 100110** | **the 20 periodic beacons** |
| `honeytoken-trip` | T1190 T1552.001 | 6 | 7 | common web attack 31104 on the failed traversals, **honeytoken 100100 (L13)** | **the successful read of the decoy** |

None of these alerts is linked to another. `socassist incidents` turns them into three
incidents, one per story (see
[docs/detection-and-correlation.md](../docs/detection-and-correlation.md)).

### Benign scenarios (false-positive traps)

Recorded on 2026-12-18, more than 15 minutes apart on each host so that correlation never joins
them, into `tests/fixtures/wazuh-benign/` (never mixed with the attacks). Each is ordinary work
shaped like an attack; `socassist eval-purple` measures how many reach the war room
([ADR 0012](../docs/adr/0012-purple-team-evaluation.md)).

| Scenario | Looks like | Alerts | Events | What Wazuh raised | Incident (rules) |
|---|---|---:|---:|---|---|
| `benign-admin-maintenance` | T1078, T1548.003 | 6 | 6 | key login 5715, first sudo of the account 5403, sudo to root 5402 | medium |
| `benign-nightly-backup` | T1560.001, T1567 | 2 | 5 | first sudo of the account 5403; the 378 MB upload raises no alert, our large-upload and archive detectors flag it | **critical** |
| `benign-web-deploy` | T1505.003 | 5 | 8 | key login 5715, **two PHP files added 554** (our web-root detector: T1505.003), first sudo 5403 | **critical** |
| `benign-password-typo` | T1110, T1078 | 4 | 4 | two failures 5760, then the success 5715 | medium |

On the rules alone, **all four reach the war room** (an incident of medium severity or more).
With the lab's fictional organisation context ([context/organisation.yaml](context/organisation.yaml),
[ADR 0013](../docs/adr/0013-organisation-context.md)), the backup, the release and the
maintenance fall to `low`; the password typos stay for the model and the analyst.

## Honeytokens

`prepare-runtime.sh` plants `/srv/app/config/.backup.env` on `srv-web-01`: decoy credentials
for `svc-backup`, an account that exists on no host. Nobody legitimate reads it, so any use
of it is a high-confidence signal (Wazuh rule 100100 and the assistant's `honeytoken` rule).

## Custom Wazuh rules

```bash
scripts/reload-rules.sh   # copy local_rules.xml + wazuh_manager.conf into the manager, validate, reload, test
scripts/test-rules.sh     # run wazuh/rules-tests.tsv through wazuh-logtest
```

The manager copies its mounted configuration only when the container is **created**, so a
plain restart keeps the old rules: always use `reload-rules.sh`. Recreating the manager
container also resets event archiving; re-run `bootstrap.sh` afterwards.

## The SOC assistant's executor (active response)

```bash
scripts/upgrade-targets.sh   # rebuild the targets with soc-response and its tools (keeps agent ids)
scripts/reload-rules.sh      # rules 100200/100201: what soc-response did, confirmed by alert
scripts/create-api-user.sh   # API user soc-assistant: active response + read on agents 001, 002 only
scripts/create-indexer-reader.sh  # indexer user socassist-reader: read on wazuh-alerts-*, wazuh-archives-* only
```

Then on your machine: `make tunnel-wazuh` (now also forwards the API, 55000), `make wazuh-api-cert`,
and set `SOCA_RESPONSE_EXECUTOR=wazuh`, `SOCA_WAZUH_API_PASSWORD` (the `WAZUH_SOC_API_PASSWORD`
of lab/.env) and `SOCA_WAZUH_API_CERT=.lab/wazuh-api.pem`. Check a block by hand with
`docker exec soc-targets-srv-web-01-1 iptables -S | grep soc-assistant`.

## A remote agent (real logs)

To watch a real host as well as the lab targets, install the Wazuh agent there (same version
as the manager, from Wazuh's signed package repository) and connect it over a VPN:

1. On the lab host, set `LAB_AGENT_IP` in `lab/.env` to the lab host's VPN address
   (`ip -4 -br addr`), then `scripts/start-wazuh.sh` (it recreates the manager and turns the archived events
   back on: the image turns them off whenever the container is recreated).
   Only port 1514 is published, on that address only. Docker bypasses the host firewall, so the
   bind address and the VPN's access rules (allow the agent host to reach 1514, nothing else)
   are the controls.
2. Point the agent's `<client><server><address>` at the same address, port 1514, `tcp`.
3. Register it from your machine. The enrolment port (1515) is never published: the key goes
   from the manager to the agent over SSH, on stdout only:

```bash
ssh LAB 'cd sre-soc-assistant/lab && scripts/enrol-remote-agent.sh NAME' \
  | ssh REMOTE 'sudo install -m 640 -o root -g wazuh /dev/stdin /var/ossec/etc/client.keys \
                && sudo systemctl restart wazuh-agent'
```

The agent is observed only: `create-api-user.sh` lists the agents the executor may act on,
and a host whose loss would cut you off (a VPN server, the SIEM) should never be among them.
Its logs are real data (attackers' and users' addresses): keep the model local.

## The war room (Mattermost)

```bash
make chat-up     # from the repository: Mattermost 12.2 + PostgreSQL 17 on 127.0.0.1:8065
make chat-down   # stop, keep the data
```

`lab/mattermost/bootstrap.sh` (what `chat-up` runs) is re-runnable: it creates the team `soc`,
the channel `~soc-incidents` (one thread per incident), the private channel `~soc-leads` (its
members are the leads who may give a two-person action its second approval), a system admin,
three analysts (`alice`, `bob`, `carol`, who is a lead) and the bot `socassist` with a token.
Passwords and the token go to `lab/mattermost/.env` (mode 600, never committed). Telemetry,
security-update pings, push notifications and the plugin marketplace are off. E-mail
notifications go to **Mailpit**, a mail catcher that delivers nothing: sign out of an analyst's
account, let a serious incident mention the channel, and read the e-mail they would have
received on http://127.0.0.1:8025. For now it runs on the
analyst's laptop; ADR 0005 places it on the lab VM later.

The compose file fixes the network (`172.31.0.0/24`, Mattermost at `172.31.0.10`): button clicks
reach `socassist chat serve` on the gateway `172.31.0.1`, named `soc-assistant` inside
Mattermost, the only internal address it may call. The bootstrap also writes `SOC_ACTION_KEY`,
the key that signs the buttons; copy it to `SOCA_CHAT_ACTION_KEY` in `.env`.

## Recording offline fixtures

```bash
scripts/reset-targets.sh                     # clean logs and files; wait ~90 s
scripts/record-scenario.sh ssh-bruteforce-ato
# -> recordings/<id>.alerts.jsonl and recordings/<id>.events.jsonl
```

The recordings are copied to `tests/fixtures/wazuh/` in the repository, so ingestion and
correlation code can be developed and tested without the lab. They contain only lab addresses,
documentation addresses and `.example` domains (checked before committing).

## Files and secrets

| Path | Committed? |
|---|---|
| `wazuh/*.yml`, `*.tpl`, `targets/`, `replay/`, `scripts/` | yes |
| `tests/fixtures/wazuh/*.jsonl` (recordings) | yes |
| `.env` (generated passwords, mode 600) | **never** |
| `wazuh/config/wazuh_indexer_ssl_certs/`, rendered `internal_users.yml` and `wazuh.yml` | **never** |
| `runtime/`, `runtime.archive/`, `recordings/`, `captures/` | no, local to the lab host or your machine |
| `agent-keys/` (agents' enrolment keys) | **never** |
| `mattermost/.env` (war-room passwords, bot token) | **never** |

## Stop and reset

```bash
scripts/reset-targets.sh                                              # clean targets (non-destructive)
docker compose -f targets/docker-compose.yml down                     # remove the targets
docker compose --env-file .env -f wazuh/docker-compose.yml down       # stop Wazuh, keep its data
docker compose --env-file .env -f wazuh/docker-compose.yml down -v    # stop Wazuh and erase its data
```

Removing the targets' containers loses their agent keys: the agents enrol again under new ids
(remove the old ones with `docker exec soc-wazuh-wazuh.manager-1 /var/ossec/bin/manage_agents -r <id>`).
