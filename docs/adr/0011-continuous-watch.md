# ADR 0011 — `socassist watch`: incremental, incident-stable, budgeted, quiet about Internet noise

* **Status:** Accepted — 2026-12-17 (phase 7.4 of the [roadmap](../roadmap.md); builds on
  [ADR 0003](0003-deterministic-detection-first.md), [ADR 0005](0005-chatops-war-room.md) and
  [ADR 0009](0009-langgraph-response-session.md))
* **Context:** Until now the assistant ran on demand: `socassist incidents|triage|chat post` read
  a time window, correlated it and stopped. A SOC needs it to run unattended on its real Wazuh.
  The first real source, an Internet-facing server observed since 2026-12-17, showed what that
  means within ten minutes:
  * three SSH brute forces from three Internet addresses, each a separate **medium** incident:
    at that rate, one war-room thread per attacker would bury the channel;
  * the administrator's own SSH session, from a public address, became a medium incident with
    five tactics, and threat intelligence **sent that address to VirusTotal and AbuseIPDB**;
  * an incident's id is a hash of its signals and a signal's id a hash of its events, so a
    brute force that is still going gets a new id at every read.

## Decision

* **Incremental reads, a persisted cursor.** Every `SOCA_WATCH_INTERVAL_S` (60 s) the loop reads
  what the indexer received since its cursor, minus an overlap (`SOCA_WATCH_OVERLAP_S`, 120 s)
  for documents indexed late; event ids are stable, so the overlap is de-duplicated. Events of
  the last `entity_window_h` (24 h) are kept and correlated again at each cycle: correlation is
  deterministic and fast, and only a full window links a login to the brute force before it.
  State (cursor, tracked incidents, queue) lives in `.data/watch/`, written atomically, so a
  restart resumes where it stopped.
* **A tracked incident keeps its first id.** A new incident is matched to the tracked incident
  it shares events with (events, not signals: a signal's id moves as its burst grows). Only
  incidents with events not seen before cause anything: a new one is queued for triage, a grown
  one gets a short, deterministic update in its thread (new signals, severity change). Two
  tracked incidents that merge are linked; the older id stays.
* **The model is budgeted.** Only incidents at or above `SOCA_WATCH_MIN_SEVERITY` (medium) are
  triaged and get a thread, one at a time, most severe first, at most
  `SOCA_WATCH_MAX_TRIAGES_PER_HOUR` (6). The rest waits in the persisted queue. A grown incident
  is triaged again only when its severity rises or it gains an ATT&CK technique.
* **Internet background noise is grouped.** An incident whose events are all failed
  authentications (Wazuh groups `authentication_failed`, `authentication_failures`,
  `invalid_login`) is noise: it goes to one thread per host, "background noise", summarised at
  most every `SOCA_WATCH_DIGEST_MIN` (60 min) with counts and the top addresses, together with
  incidents below the severity threshold. The day one of those addresses logs in, or does
  anything else, correlation links it and the incident leaves the noise: it is triaged and gets
  its own thread.
* **Trusted sources.** `SOCA_TRUSTED_SOURCES` lists networks that are ours without being
  internal (the administrators' public addresses, a bastion, a VPN exit): like internal ones,
  they are never an attacker entity and never sent to an external intelligence service.
  `watch` also looks up local feeds only unless `--external-intel` is given, until phase 8
  settles what may leave the company.
* **Snapshots are the contract with `chat serve`.** When an incident is triaged, `watch` writes
  it with its events to `.data/watch/incidents/<id>.json`. `chat serve` reads incidents it did not
  detect itself from there, so buttons work for incidents found after it started. The response
  session stays on the snapshot the analyst saw; growth is reported in the thread, never slipped
  under a pending approval.
* **Failures are waited out, not fatal.** Indexer down: back off (doubling, up to 10 min), the
  cursor does not move. Model or Mattermost down: the incident stays queued and is retried at the
  next cycle. SIGINT or SIGTERM: the cycle finishes, state is written, the loop stops. Every cycle
  that did something is one audit entry (`watch.cycle`: events read, incidents new, grown,
  merged, triaged, queued, digests, errors); quiet cycles are only logged.
* **Two modes for tests and operations:** `--once` runs one cycle (tests, cron) and `--dry-run`
  posts nothing and triages nothing, printing what it would do.

### Alternatives considered

* **One thread per attacker address.** Faithful to Wazuh, unusable: three threads in ten minutes
  on one small server, none of which needs a human.
* **Raise the severity threshold instead of grouping noise.** It would also hide the brute force
  that *succeeded*, which is the one that matters. Grouping keeps the threshold for real
  incidents and lets correlation decide when noise stops being noise.
* **Match incidents by signal ids.** Simpler, but a growing burst changes its signal's id: every
  read would look like a new incident.
* **Run the watch loop inside `chat serve`.** One process fewer, but a slow triage would hold the
  callbacks, and a crash would take both down. Two processes sharing `.data/` become two service
  units in phase 8.
* **Read only the new events and correlate them alone.** Cheaper, but a login would never meet
  the brute force of an hour before.

### Consequences

* Latency: an incident reaches the war room after detection (≤ one interval) plus its triage,
  minutes on a CPU-only model; the budget can make it wait longer, by design.
* The window is held in memory: at `SOCA_INGEST_MAX_EVENTS` (200,000), a few hundred MB.
* An update (growth, merge) that cannot be posted is reported, not retried: the next growth or
  the triage card says the same. Only triages wait in the queue.
* Stopping waits for the cycle in progress, a triage included (minutes on a CPU).
* Merges and noise grouping are heuristics: the purple-team evaluation (phase 7.5) measures
  what they hide.
