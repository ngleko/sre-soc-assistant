# Detection & correlation

How 81 raw events become 3 incidents, with no LLM involved (ADR
[0003](adr/0003-deterministic-detection-first.md)). The code is in `src/soc_assistant/`
(`ingest/`, `detection/`, `correlation/`, `intel/`, `attack.py`), and the command is
`socassist incidents`.

```mermaid
flowchart LR
    A[("wazuh-archives-*<br/>every event")] --> N
    B[("wazuh-alerts-*<br/>stock + custom rules")] --> N
    F[["recorded fixtures<br/>tests/fixtures/wazuh"]] -.->|offline| N
    N["Normalise<br/>stable ids · entities<br/>de-duplicate"] --> S1["Wazuh alerts<br/>bursts collapsed"]
    N --> S2["Behavioural rules<br/>beaconing · transfer · staging<br/>mining · persistence · honeytokens<br/>prompt injection"]
    S1 & S2 --> V["ATT&CK check<br/>official v20.1 dataset"]
    V --> C["Correlate<br/>shared entity ≤ 24 h<br/>same host ≤ 15 min, same actor"]
    C --> E["Enrich<br/>local feeds · VirusTotal · AbuseIPDB<br/>reserved values never leave"]
    E --> I["Incidents<br/>severity · kill chain<br/>why grouped · intel"]
```

## 1. Ingestion and normalisation (`ingest/`)

* Both indices are read for a time window, paginated with `search_after`. The manager's own logs
  and compliance scans (SCA) are skipped.
* **Bounded, for a real SIEM.** Alerts are read first, then archived events until
  `SOCA_INGEST_MAX_EVENTS` documents (200,000 by default, about 1 KB each in memory): on a busy
  installation the archives hold millions of events a day, and alerts matter most. Only the
  fields the normaliser uses are requested, which also carries less personal data. When the cap
  is reached, or when the archives are empty (archiving, `logall_json`, is off in a default
  Wazuh install, and the behavioural rules then see alerts only), the CLI says so.
* A log line longer than `SOCA_INGEST_MAX_LINE_CHARS` (4,096) is cut and marked: the line is
  attacker-controlled, and one huge line must not fill the model's context.
* Every document becomes an `Event` with a **stable id**: a hash of host, log location, timestamp
  and log line. An alert and its archived copy get the same id and merge into one event that
  carries the rule. With the lab recordings, 137 documents give 81 events, 54 of them alerts.
* The normaliser **parses what Wazuh's decoders leave out**. From proxy logs it takes the bytes
  transferred, the destination address and the **real event time**, which is the log's own epoch
  and not the time the event was ingested. From syslog it takes cron and sudo command lines.
* **Entities** are extracted on purpose, not by regex over everything:

| Kind | Taken from | Not taken |
|---|---|---|
| `ip` | source IP of auth/web events, destination of proxy events | our own networks (`SOCA_INTERNAL_NETWORKS`) and trusted sources (`SOCA_TRUSTED_SOURCES`) |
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

**Wazuh alerts at level ≥ 3** (`SOCA_MIN_ALERT_LEVEL`) become signals. This includes the lab's
two custom rules (section 5). If the same rule fires on the same host with the same entities
within 5 minutes, those alerts are collapsed into one signal. For example, eleven
"non-existent user" alerts become one signal marked "(x11)".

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
| `honeytoken` | decoy account in any log line, decoy file in a URL or changed (`SOCA_HONEYTOKEN_*`) | T1552.001 | 13 | the **successful** HTTP read of the decoy raised no Wazuh alert |
| `prompt-injection` | log text addressed to an AI: imitates the prompt's delimiters, says "ignore previous instructions", talks to an "AI analyst", dictates the classification, or embeds answer fields; or two weaker cues together (claims an authorised test, mimics a system message, says it is not an attack) | none (ATLAS AML.T0051.001) | 12 | an instruction planted in a User-Agent was obeyed by the LLM |

**Honeytokens.** A honeytoken is a decoy that exists only to be found by an intruder: there is
no legitimate use, so there are no false positives. The lab plants
`/srv/app/config/.backup.env` on the web server. It holds credentials for `svc-backup`, an
account that exists on no host.

**Prompt injection as evidence.** An attacker who expects an LLM to read the logs can plant
instructions in what they control (User-Agent, URL, account or file name). The rule looks for
text aimed at a model, not for attacks in general: SQL injection or path traversal strings do not
trigger it, and neither does a scanner that only says it is authorised. No legitimate log line
talks to a model, so one line is enough. ATT&CK has no technique for it (MITRE ATLAS calls it
AML.T0051.001, indirect prompt injection), so the signal carries no ATT&CK id. The triage then
treats the incident with suspicion ([llm-triage.md](llm-triage.md#4-grounding-triagegroundingpy)).

## 3. ATT&CK validation (`attack.py`)

Every technique id is checked against the **official MITRE ATT&CK Enterprise dataset**,
whatever its source: Wazuh rules, our rules, and later the LLM. The package ships a compact
extract of release 20.1: 867 techniques, of which 706 are active, about 80 KB. It is rebuilt
from MITRE's STIX bundle by `scripts/update-attack.py`.

* A **revoked** id is replaced by its successor, and the change is noted.
* A **deprecated** or **unknown** id is dropped, and the drop is noted. Invented ids from an LLM
  will hit this check.
* **Tactics always come from the catalogue**, never from the source, because sources lag
  behind. Wazuh 4.14 still labels alerts "Defense Evasion", a tactic that ATT&CK v20 replaced
  with "Stealth" and "Defense Impairment".

## 4. Correlation (`correlation/`)

Two signals are linked when they:

* share a **linking entity** (external IP, account, domain or file hash) and are less than
  `SOCA_ENTITY_WINDOW_H` hours apart (default 24): this is strong evidence; or
* happened on the **same host** less than `SOCA_HOST_GAP_MIN` minutes apart (default 15; 0 turns
  this link off): this is **weak** evidence. It is refused when both groups have external
  source addresses and share none, because that means **two different attackers**.

Only addresses that **connected in** count as actors; addresses that were *contacted* (a C2
server, an upload destination) do not. A trusted source (`SOCA_TRUSTED_SOURCES`, an
administrator's public address) is no attacker entity, but it is still an actor of its own: on
the first real server watched, an administrator's session and an Internet brute force a few
minutes apart were merged into one incident until it was. Links are transitive (union-find).

The distance between two signals is measured **between their time spans** and not between two
instants. A beacon series lasting 20 minutes therefore links to the cron job that started it,
even though the series *ends* much later.

> Why the actor rule exists. When the six scenarios were recorded back to back, the honeytoken
> attacker was active on `srv-ssh-01` three minutes after the exfiltration. Time proximity
> alone merged everything into **one** incident. With the actor rule, the result is the three
> stories of the ground truth.

Each incident carries:
* its signals in time order;
* its entities;
* its validated ATT&CK techniques;
* its tactics in **kill-chain order**;
* the list of **reasons it was grouped**, so an analyst can check why;
* its threat-intelligence verdicts;
* a score and a severity.

The score is the highest signal level, plus up to 3 for the number of kill-chain stages, plus 1
when a behavioural rule confirms a Wazuh alert, plus 1 for a *malicious* intel verdict. The score
maps to a severity: ≥ 13 is critical, ≥ 10 high, ≥ 6 medium. The ids are hashes of the member
signals, so the same events always give the same incidents.

With an organisation context ([ADR 0013](adr/0013-organisation-context.md)), the signals a
declared routine covers are marked, capped at level 3, and left out of the score: it is computed
from the other signals (their level and their kill-chain span). An incident of routine signals
only is `low`; its id and its evidence do not change.

## 5. Custom Wazuh rules (`lab/wazuh/config/wazuh_cluster/local_rules.xml`)

| Rule | Level | Fires on | ATT&CK |
|---|---:|---|---|
| 100100 | 13 | any SSH attempt with the decoy account `svc-backup` | T1552.001 |
| 100110 | 10 | a cron job running a program from a hidden directory (`/srv/app/.cache/…`) | T1053.003, T1564.001 |

`lab/wazuh/rules-tests.tsv` lists the expected rule for each sample line, including a legitimate
root cron job that must **not** fire. `scripts/test-rules.sh` runs them through the real
decoders and rules with `wazuh-logtest`. A unit test also checks that the XML is well formed and
that every rule has at least one test line.

Deployment pitfall: the manager copies its mounted configuration only **when the container is
created**. After editing the rules, run `scripts/reload-rules.sh`. It copies the file in,
validates the whole ruleset with `wazuh-analysisd -t`, restarts the Wazuh processes and runs the
tests. Recreating the container would also reset event archiving (re-run `bootstrap.sh`).

## 6. Threat intelligence (`intel/`)

| Source | When | What it is asked |
|---|---|---|
| Local CSV feeds | `SOCA_INTEL_FEEDS` or `--feed` | everything, offline |
| VirusTotal v3 | `SOCA_VIRUSTOTAL_API_KEY` set | external IPs, domains, file hashes |
| AbuseIPDB v2 | `SOCA_ABUSEIPDB_API_KEY` set | external IPs |

Privacy is enforced in code. External services receive only IPs, domains and file hashes. Never
sent:
* hostnames, accounts, log lines;
* internal addresses;
* **reserved values**: documentation ranges, `.example`, `.test`, `.local` and other special-use
  names.

Other safeguards:
* each indicator is looked up once per run;
* external calls are capped by `SOCA_INTEL_MAX_LOOKUPS` (free quotas are small);
* a failing source is reported, never fatal;
* indicators are **defanged** (`evil[.]example`) when displayed.

The lab feed (`lab/intel/lab-feed.csv`) is fictional, and like a real feed it knows only part of
the attackers' infrastructure. It flags the brute-force IP and the mining pool as malicious, the
C2 domain as suspicious, and the file-sharing service as harmless. That last verdict is a
reminder that a "clean" service can still be used for exfiltration.

## 7. Results on the lab

```text
$ uv run socassist incidents --fixtures tests/fixtures/wazuh --feed lab/intel/lab-feed.csv
81 events (54 Wazuh alerts) -> 34 signals (12 from behavioural rules) -> 3 incident(s)
Threat intel: feed:lab-feed; 0 external lookup(s); 0 reserved/internal indicator(s) never sent outside; 0 error(s)
```

| Story (scenarios) | Incident | Hosts | Linked by | ATT&CK recall | Intel |
|---|---|---|---|---:|---|
| `deploy` takeover (brute force, miner, exfiltration) | critical, 19 signals | srv-ssh-01 | `ip:203.0.113.45`, `user:deploy`, mining domain, same host | **8 / 9** | brute-force IP and pool: malicious |
| web compromise (SQLi + web shell, C2 implant) | critical, 11 signals (one is the planted prompt injection) | srv-web-01 | `ip:203.0.113.77`, `user:www-data`, same host | **4 / 5** | C2 domain: suspicious |
| honeytoken trip (path traversal, decoy login) | critical, 4 signals | srv-web-01 **and** srv-ssh-01 | `ip:192.0.2.66` only | **2 / 2** | unknown to the feed |

The run against the live indexer gives the same three incidents, with the same ids. Two
techniques are still not found:
* **T1036.005**, a binary named like a kernel thread;
* **T1105**, a tool downloaded onto the host.

Both need reasoning about names and context, which is the LLM's job in phase 3.

`tests/test_detection_correlation.py` checks these results against the ground truth:
* one incident per story;
* the expected hosts, attacker IPs, domains and accounts;
* an ATT&CK recall of at least 0.8;
* no invalid technique.

A change that degrades detection therefore breaks the build.

## 8. Limits (known, on purpose)

* The actor rule needs a source address. Two attacks that both leave only actor-less traces
  (FIM changes, cron edits) on the same host within 15 minutes would still merge.
* The thresholds (8 beacons, 20 % jitter, 100 MB) are lab defaults, not tuned on real traffic.
* Identical log lines written in the same millisecond cannot be told apart and count as one
  event (the replay of three identical requests shows as two).
* The large-transfer and web-script detectors cannot tell a backup or a release from an attack:
  only the organisation can, through its context file (ADR 0013).
* Squid's byte count covers both directions of a tunnel, so a large *download* also triggers
  `large-transfer`.
* Some Wazuh mappings are loose. Rule 31104 ("common web attack") maps to T1055 (Process
  Injection), which brings "Privilege Escalation" and "Stealth" into the honeytoken incident.
  The catalogue validates ids; it cannot judge whether a mapping is relevant.
