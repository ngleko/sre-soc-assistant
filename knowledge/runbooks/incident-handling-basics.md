---
id: incident-handling-basics
title: Incident handling basics
techniques: []
---

# Incident handling basics

## Principles

Follow the incident response life cycle (NIST SP 800-61): preparation, detection and analysis,
containment, eradication, recovery, and lessons learned. Every action is decided and executed
by a human responder; the assistant proposes, cites its sources and never acts on its own.

## Evidence first

* Before changing anything, preserve evidence: copy the relevant logs, hash suspicious files,
  snapshot the virtual machine or its disk, note exact times in UTC.
* Prefer reversible containment (block, isolate, disable) to destructive actions (delete, wipe)
  until the scope is understood.
* Keep a timeline of every action taken, by whom and when.

## Scoping

* Ask what the attacker could reach from each compromised account and host: credentials stored
  there, network access, data.
* Search all hosts for each indicator found (addresses, domains, hashes, file names), not only
  the host that alerted.

## Communication

* Inform the incident manager when severity is high or critical; involve the data protection
  officer as soon as personal data may be affected.
* Do not discuss the incident on channels the attacker may read (a compromised mailbox or chat
  account).

## Lessons learned

* Record the root cause, the detection gap (what fired late or not at all) and the fix, so that
  the next similar incident is detected earlier and handled faster.
