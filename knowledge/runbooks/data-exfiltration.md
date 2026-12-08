---
id: data-exfiltration
title: Data staging and exfiltration
techniques: [T1560.001, T1074.001, T1567.002, T1048, T1041, T1548.003]
---

# Data staging and exfiltration

## When to use

Data collected into an archive (`tar`, `zip`, `7z`, often as root through `sudo`, often in
`/tmp` with a hidden name) and/or an unusually large outbound transfer, typically to a file
sharing or cloud storage service (T1567.002) or to an attacker server.

## Triage

* Size the transfer: bytes sent, destination domain and address, duration, the host and the
  account. Compare with the host's normal egress volume.
* Identify **what** was taken: the paths given to the archiver, the files touched just before,
  markers left by the attacker. Customer or personal data changes the response (legal
  notification duties, e.g. GDPR: 72 hours to notify the authority).
* Find the staging archive (`/tmp/.*.tgz` ...) and keep it as evidence before anything deletes it.
* Link the exfiltration to the access that made it possible: which account, how it got its
  privileges (sudo rights, account takeover).

## Containment

* Block the destination domain and address at the egress proxy.
* Contain the account and the host used (lock the account, isolate the host if root was used).
* If the destination is a legitimate service (file sharing, cloud storage), ask the provider to
  remove the uploaded content and preserve their logs.

## Eradication

* Remove the attacker's access (credentials, keys, persistence), as in the account-takeover
  runbook.
* Remove the staging archives after preserving copies and hashes.

## Recovery

* Restrict egress: allow-list destinations for servers, deny uploads to file-sharing services
  from production hosts, alert on transfers over a size threshold.
* Inform the data protection officer and management with the scope of the data concerned.

## Pitfalls

* A proxy byte count may include both directions of a tunnel: confirm the direction before
  declaring an upload.
* A legitimate service is not a harmless destination: reputation feeds will call it clean.
