---
id: c2-beaconing
title: Command-and-control beaconing
techniques: [T1071.001, T1573, T1105, T1053.003, T1564.001]
---

# Command-and-control beaconing

## When to use

A host connects to the same external domain at regular intervals (every 60 s, 5 min ...) with
small, similar payloads: an implant checking in with its command-and-control (C2) server over
web protocols (T1071.001). Often preceded by a tool or implant being **downloaded** onto the
host (Ingress Tool Transfer, T1105) and by a persistence entry that restarts it (cron, T1053.003).

## Triage

* Measure the regularity: interval, jitter, number of connections, bytes per connection, first
  and last connection. Humans and most software updates are not that regular.
* Check the domain: age, reputation, whether any other host contacts it. A domain that imitates
  a CDN or telemetry service is common.
* Find the process making the connections and its binary; how it was written to disk (a new
  file in a hidden directory created by the web server or a user account right before the
  first beacon means a tool was transferred in, T1105) and how it restarts (cron, systemd).
* Look for what the C2 channel was used for afterwards: new files, commands, larger transfers.

## Containment

* Block the C2 domain and its addresses at the egress proxy and DNS (sinkhole if available).
* Isolate the host from the network while keeping it running for evidence.
* Disable the persistence entry so the implant does not restart.

## Eradication

* Collect the implant binary and its hash, then remove it and its persistence.
* Close the initial access (often a web shell or stolen credentials) before reconnecting.
* Rebuild the host if the implant ran as root or the initial access is not understood.

## Recovery

* Add the domain, its addresses and the implant hash to the threat-intelligence feed and search
  for them on every other host.
* Enforce egress through the proxy only, with alerting on periodic connections.

## Pitfalls

* Blocking the domain alone: the implant may have fallback domains or addresses.
* Ending the investigation at the beacon: it is the symptom, not the entry point.
