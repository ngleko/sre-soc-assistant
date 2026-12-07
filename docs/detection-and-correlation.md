# Detection & correlation

How 75 raw events become 2 incidents, with no LLM involved (ADR
[0003](adr/0003-deterministic-detection-first.md)). The code is in `src/soc_assistant/`
(`ingest/`, `detection/`, `correlation/`), and the command is `socassist incidents`.

```mermaid
flowchart LR
    A[("wazuh-archives-*<br/>every event")] --> N
    B[("wazuh-alerts-*<br/>rule matches")] --> N
    F[["recorded fixtures<br/>tests/fixtures/wazuh"]] -.->|offline| N
    N["Normalise<br/>stable ids · entities<br/>de-duplicate"] --> S1["Wazuh alerts<br/>bursts collapsed"]
    N --> S2["Behavioural rules<br/>beaconing · large transfer<br/>staging · mining · persistence"]
    S1 & S2 --> C["Correlate<br/>shared entity ≤ 24 h<br/>same host ≤ 15 min"]
    C --> I["Incidents<br/>severity · kill chain<br/>why grouped"]
```

## 1. Ingestion and normalisation (`ingest/`)

* Both indices are read for a time window, paginated with `search_after`. The manager's own logs
  and compliance scans (SCA) are skipped.
* Every document becomes an `Event` with a **stable id**: a hash of host, log location, timestamp
  and log line. An alert and its archived copy get the same id and merge into one event that
  carries the rule. With the lab recordings, 122 documents give 75 events, 47 of them alerts.
* The normaliser **parses what Wazuh's decoders leave out**. From proxy logs it takes the bytes
  transferred, the destination address and the **real event time**, which is the log's own epoch
  and not the time the event was ingested. From syslog it takes cron and sudo command lines.
* **Entities** are extracted on purpose, not by regex over everything:

| Kind | Taken from | Not taken |
|---|---|---|
| `ip` | source IP of auth/web events, destination of proxy events | our own networks (`SOCA_INTERNAL_NETWORKS`) |
| `user` | account logged into, sudo caller, cron owner | `root`, and **usernames tried in failed logins** (attacker input) |
| `domain` | proxy destination | |
| `hash` / `file` | FIM sha256 / host-qualified path | |
| `host` | agent name | |

> Note: Python's `ipaddress` flags the documentation ranges used by the lab (RFC 5737) as
> *private*. "External" is therefore defined by an explicit list of internal networks, not by
> `is_private`.

The raw log line is kept in `Event.message` and is **untrusted**: it can contain
attacker-controlled text, like the prompt injection planted in a User-Agent. The CLI renders it
as plain text, never as Rich markup. Phase 4 adds the guardrails for the LLM.

## 2. Signals (`detection/`)

A signal is a Wazuh alert (`engine: wazuh`) or one of our behavioural rules (`engine: rules`).
Each signal cites the ids of the events it is built from.

**Wazuh alerts at level ≥ 3** (`SOCA_MIN_ALERT_LEVEL`) become signals. If the same rule fires
on the same host with the same entities within 5 minutes, those alerts are collapsed into one
signal. For example, eleven "non-existent user" alerts become one signal marked "(x11)".

**Behavioural rules** look at the archived events, including those no Wazuh rule matched:

| Rule | Logic | ATT&CK | Level | Closes which gap |
|---|---|---|---:|---|
| `beaconing` | ≥ 8 connections host→domain, intervals ≥ 10 s varying < 20 % of their mean | T1071.001 | 10 | C2 beacons raised no alert |
| `large-transfer` | one proxied connection ≥ 100 MB | T1567.002 | 12 | the 341 MB upload raised no alert |
| `archive-staging` | `tar`/`zip`/`7z`… run through sudo | T1560.001 | 8 | staging was only "sudo executed" |
| `cryptomining` | miner flags (`--donate-level`, `stratum+tcp://`) or mining-pool ports | T1496 | 10 | proxy denials did not say "mining" |
| `ssh-key-added` | FIM change on `.ssh/authorized_keys` | T1098.004 | 10 | Wazuh FIM alerts carry no ATT&CK id |
| `web-shell` | server-side script added under a web root | T1505.003 | 12 | idem |
| `cron-persistence` | crontab replaced | T1053.003 | 7 | idem |

## 3. Correlation (`correlation/`)

Two signals are linked when they:

* share a **linking entity** (external IP, account, domain or file hash) and are less than
  `SOCA_ENTITY_WINDOW_H` hours apart (default 24); or
* happened on the **same host** less than `SOCA_HOST_GAP_MIN` minutes apart (default 15; 0 turns
  this link off).

Links are transitive (union-find). The distance between two signals is measured **between their
time spans** and not between two instants. A beacon series lasting 20 minutes therefore links to
the cron job that started it, even though the series *ends* much later.

Each incident carries:
* its signals in time order;
* its entities;
* its ATT&CK techniques;
* its tactics in **kill-chain order**;
* the list of **reasons it was grouped**, so an analyst can check why;
* a score and a severity.

The score is the highest signal level, plus up to 3 for the number of kill-chain stages, plus 1
when a behavioural rule confirms a Wazuh alert. The score maps to a severity: ≥ 13 is critical,
≥ 10 high, ≥ 6 medium. The ids are hashes of the member signals, so the same events always give
the same incidents.

## 4. Results on the lab

```text
$ uv run socassist incidents --fixtures tests/fixtures/wazuh
75 events (47 Wazuh alerts) -> 27 signals (9 from behavioural rules) -> 2 incident(s)
```

| Incident | Host | Linked by | Entities found | ATT&CK recall |
|---|---|---|---|---:|
| critical, 18 signals | srv-ssh-01 | `ip:203.0.113.45`, `user:deploy`, mining domain, same host | both attacker IPs, `deploy`, pool and file-sharing domains | **8 / 9** |
| critical, 9 signals | srv-web-01 | `ip:203.0.113.77`, `user:www-data`, same host | both attacker IPs, `www-data`, C2 domain | **4 / 5** |

The first incident covers three scenarios replayed separately: the brute force and account
takeover, the miner installed later with the planted key, and the exfiltration. The second
covers the web compromise and the C2 implant it dropped.

The run against the live indexer gives the same two incidents, with the same ids. Two techniques
are still not found:
* **T1036.005**, a binary disguised as a kernel thread;
* **T1105**, a tool downloaded onto the host.

Both need reasoning about names and context, which is the LLM's job in phase 3.

`tests/test_detection_correlation.py` checks these results against each scenario's ground
truth: entities, accounts, and an ATT&CK recall of at least 0.8 per incident. A change that
degrades detection therefore breaks the build.

## 5. Limits (known, on purpose)

* Linking by host is coarse. On a busy host, unrelated alerts less than 15 minutes apart would
  merge. Tune `SOCA_HOST_GAP_MIN`, or set it to 0 and rely on entities only.
* The thresholds (8 beacons, 20 % jitter, 100 MB) are lab defaults, not tuned on real traffic.
* Squid's byte count covers both directions of a tunnel, so a large *download* also triggers
  `large-transfer`.
* No enrichment yet (reputation, ATT&CK dataset validation, honeytokens): these are the next
  items of phase 2.
