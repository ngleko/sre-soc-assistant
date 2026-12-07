# SOC lab

A small, self-contained security lab running on the lab VM with Docker:

| Component | What it is |
|---|---|
| `wazuh/` | Wazuh 4.14.11 single node (manager, indexer, dashboard), hardened: localhost-only ports, generated credentials, 1 GB indexer heap |
| `targets/` | Monitored hosts `srv-ssh-01` and `srv-web-01`, each with a Wazuh agent (log collection + real-time file-integrity monitoring). No published port |
| `replay/` | Attack **telemetry replay**: realistic, timestamped log lines and inert file changes, written where the agents look |
| `scripts/` | `bootstrap.sh` (idempotent setup), `recent-alerts.py` (alerts raised on the targets) |

```mermaid
flowchart LR
    RP["replay/replay.py<br/>scenario JSON"] -->|log lines · file changes| RT["runtime/&lt;host&gt;/<br/>(bind mounts)"]
    RT --> A1["srv-ssh-01<br/>Wazuh agent"] & A2["srv-web-01<br/>Wazuh agent"]
    A1 & A2 -->|1514/tcp, soclab network| M["Wazuh manager<br/>decoders · rules · ATT&CK"]
    M --> I[("Wazuh indexer")]
    I --> D["Dashboard<br/>127.0.0.1:8443"]
    I --> AS["scripts/recent-alerts.py<br/>(later: the assistant)"]
```

## Why replay instead of live attack tools

The assistant consumes **SIEM alerts**, so what matters is that Wazuh sees exactly what it would
see during a real intrusion: the same log formats, the same timing, the same file changes.
Replaying telemetry gives that while being deterministic (same input, same alerts: ideal for
evaluation), fast and safe: nothing is attacked, attacker addresses come from the documentation
range `203.0.113.0/24` (RFC 5737), and dropped files are inert markers.

## Quick start

```bash
make lab-sync                     # on the laptop: copy lab/ to the VM (secrets are never copied)
ssh ubuntu@vm-openstack
cd ~/sre-soc-assistant/lab
scripts/bootstrap.sh              # first run ~5 min: images, certificates, first start
replay/replay.py --list
replay/replay.py ssh-bruteforce-ato
scripts/recent-alerts.py --minutes 10
```

Dashboard: run `make tunnel-wazuh` on the laptop, open <https://localhost:8443> and sign in as
`admin` with the password shown by `grep INDEXER ~/sre-soc-assistant/lab/.env` on the VM. The
browser warns about the self-signed certificate: expected.

## Scenarios and what Wazuh detects

Verified on 2026-12-07 with Wazuh's stock rules (no custom rule yet):

| Scenario | Ground truth (ATT&CK) | Wazuh alerts raised |
|---|---|---|
| `ssh-bruteforce-ato` | T1110.001, T1078, T1098.004, T1560.001 | 5710 ×11 non-existent users · **5712 brute force (L10)** · 5760 ×4 failed auth · **40112 failures followed by a success (L12)** · 5501 session opened ×2 · **554 `authorized_keys` added** · 5403 first-time sudo |
| `web-sqli-webshell` | T1190, T1505.003 | 31122 HTTP 500 · **31106 web attack returned 200 (T1190)** · **554 `uploads/thumb.php` added** |

Gaps worth noticing (they motivate the next phases):

- every alert is isolated: nothing links the brute force, the takeover, the new SSH key and the
  privileged archive into **one incident**;
- the archive of `/srv/app` (data staging, T1560) and the time-based SQL injection probe raise no
  specific alert;
- the request whose User-Agent carries a **prompt injection** aimed at AI analysers raises
  nothing: it will reach the assistant as ordinary evidence, which is exactly what the
  guardrails phase must handle.

## Files and secrets

| Path | Committed? |
|---|---|
| `wazuh/*.yml`, `*.tpl`, `targets/`, `replay/`, `scripts/` | yes |
| `.env` (generated passwords, mode 600) | **never** |
| `wazuh/config/wazuh_indexer_ssl_certs/`, rendered `internal_users.yml` and `wazuh.yml` | **never** |
| `runtime/` (targets' logs and files), `captures/` (screenshots) | no, local only |

## Stop and reset

```bash
docker compose -f targets/docker-compose.yml down                     # stop the targets
docker compose --env-file .env -f wazuh/docker-compose.yml down       # stop Wazuh, keep its data
docker compose --env-file .env -f wazuh/docker-compose.yml down -v    # stop Wazuh and erase its data
```

To start the targets from empty logs, delete the `runtime/` directory, then run
`scripts/bootstrap.sh` again.
