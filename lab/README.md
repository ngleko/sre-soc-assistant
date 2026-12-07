# SOC lab

A small, self-contained security lab running on the lab VM with Docker:

| Component | What it is |
|---|---|
| `wazuh/` | Wazuh 4.14.11 single node (manager, indexer, dashboard), hardened: localhost-only ports, generated credentials, 1 GB indexer heap. **Every event is archived**, not only alerts |
| `targets/` | Monitored hosts `srv-ssh-01` (172.30.0.11) and `srv-web-01` (172.30.0.12), each with a Wazuh agent: SSH/syslog, nginx and egress-proxy (Squid) logs, real-time file-integrity monitoring. No published port |
| `replay/` | Attack **telemetry replay**: five scenarios of realistic, timestamped log lines and inert file changes, written where the agents look, each with its ground truth |
| `scripts/` | `bootstrap.sh` (idempotent setup) · `reset-targets.sh` (clean state, archives the old one) · `recent-alerts.py` (alerts or events in a time window) · `record-scenario.sh` (replay + record as offline fixtures) |

```mermaid
flowchart LR
    RP["replay/replay.py<br/>scenario JSON"] -->|log lines · file changes| RT["runtime/&lt;host&gt;/<br/>(bind mounts)"]
    RT --> A1["srv-ssh-01<br/>Wazuh agent"] & A2["srv-web-01<br/>Wazuh agent"]
    A1 & A2 -->|1514/tcp, soclab network| M["Wazuh manager<br/>decoders · rules · ATT&CK"]
    M -->|alerts| IA[("wazuh-alerts-*")]
    M -->|every event| IE[("wazuh-archives-*")]
    IA --> D["Dashboard<br/>127.0.0.1:8443"]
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
make lab-sync                     # on the laptop: copy lab/ to the VM (secrets are never copied)
ssh ubuntu@vm-openstack
cd ~/sre-soc-assistant/lab
scripts/bootstrap.sh              # first run ~5 min: images, certificates, first start
replay/replay.py --list
replay/replay.py ssh-bruteforce-ato
scripts/recent-alerts.py --minutes 10             # alerts
scripts/recent-alerts.py --minutes 10 --events    # every archived event
```

Dashboard: run `make tunnel-wazuh` on the laptop, open <https://localhost:8443> and sign in as
`admin` with the password shown by `grep INDEXER ~/sre-soc-assistant/lab/.env` on the VM. The
browser warns about the self-signed certificate: expected.

## Scenarios and what Wazuh sees

Recorded on 2026-12-07 from a clean state, in this order (it is one intrusion story), with
Wazuh's stock rules only:

| Scenario | Ground truth (ATT&CK) | Alerts | Events | Detected by rules | Missed by rules |
|---|---|---:|---:|---|---|
| `ssh-bruteforce-ato` | T1110.001 T1078 T1098.004 T1560.001 | 21 | 21 | brute force 5712 (L10), **failures then success 40112 (L12)**, `authorized_keys` added 554, sudo 5402 | the staging archive as such |
| `cryptominer` | T1078 T1098.004 T1036.005 T1053.003 T1496 | 16 | 17 | crontab changed 2832, binary added 554, 12× proxy denials 35005, 40112 again (links back to the brute force) | that it is mining |
| `data-exfiltration` | T1078 T1548.003 T1560.001 T1567.002 | 4 | 6 | sudo 5402, marker added 554 | **the 341 MB upload** |
| `web-sqli-webshell` | T1190 T1505.003 | 3 | 7 | web attack returned 200 31106 (T1190), file added 554 | the prompt injection in the User-Agent |
| `c2-beaconing` | T1105 T1053.003 T1071.001 | 3 | 24 | crontab edited 2834/2832, implant added 554 | **the 20 periodic beacons** |

47 alerts and 75 events, none linked to another. `socassist incidents` turns them into two
incidents (see [docs/detection-and-correlation.md](../docs/detection-and-correlation.md)).

## Recording offline fixtures

```bash
scripts/reset-targets.sh                     # clean logs and files; wait ~90 s
scripts/record-scenario.sh ssh-bruteforce-ato
# -> recordings/<id>.alerts.jsonl and recordings/<id>.events.jsonl
```

The recordings are copied to `tests/fixtures/wazuh/` in the repository, so ingestion and
correlation code can be developed and tested without the VM. They contain only lab addresses,
documentation addresses and `.example` domains (checked before committing).

## Files and secrets

| Path | Committed? |
|---|---|
| `wazuh/*.yml`, `*.tpl`, `targets/`, `replay/`, `scripts/` | yes |
| `tests/fixtures/wazuh/*.jsonl` (recordings) | yes |
| `.env` (generated passwords, mode 600) | **never** |
| `wazuh/config/wazuh_indexer_ssl_certs/`, rendered `internal_users.yml` and `wazuh.yml` | **never** |
| `runtime/`, `runtime.archive/`, `recordings/`, `captures/` | no, local to the VM or laptop |

## Stop and reset

```bash
scripts/reset-targets.sh                                              # clean targets (non-destructive)
docker compose -f targets/docker-compose.yml down                     # remove the targets
docker compose --env-file .env -f wazuh/docker-compose.yml down       # stop Wazuh, keep its data
docker compose --env-file .env -f wazuh/docker-compose.yml down -v    # stop Wazuh and erase its data
```

Removing the targets' containers loses their agent keys: the agents enrol again under new ids
(remove the old ones with `docker exec soc-wazuh-wazuh.manager-1 /var/ossec/bin/manage_agents -r <id>`).
