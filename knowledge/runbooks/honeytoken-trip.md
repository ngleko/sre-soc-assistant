---
id: honeytoken-trip
title: Honeytoken triggered (decoy credentials or files)
techniques: [T1552.001, T1190, T1083]
---

# Honeytoken triggered (decoy credentials or files)

## When to use

A decoy was touched: the decoy credentials file was read or changed, or the decoy account was
used to log in anywhere. Decoys have no legitimate use, so this is a **high-confidence** signal
of an intruder who is searching for credentials in files (T1552.001), even when nothing else
fired.

## Triage

* Find how the decoy was reached. For a file served over HTTP, the request that read it shows
  the technique: path traversal (`../`) or a file-download parameter on a public application
  (T1190), directory listing, or a backup left in the web root.
* Find where the decoy credentials were then **tried**: SSH, databases, admin panels. The source
  address of those attempts, and the time between the read and the first attempt (an automated
  tool or a human).
* Search every other log for the same source address: it is an attacker address by definition.
* Check whether real credentials sit near the decoy (same directory, same backup): if the
  attacker could read the decoy, assume they read those too.

## Containment

* Block the source address everywhere it was seen.
* Fix or disable the access path that exposed the decoy (vulnerable download endpoint,
  misconfigured web root).
* Rotate any **real** secret that was readable through the same path.

## Eradication

* Patch the vulnerability that allowed the read (path normalisation, allow-list of files).
* Keep the decoy in place (do not reveal that it is one) unless it was changed.

## Recovery

* Add the source address to the threat-intelligence feed.
* Consider more decoys along the same path (decoy database rows, decoy API keys) to detect the
  next attempt earlier.

## Pitfalls

* Treating a failed login with the decoy account as harmless because it failed: the account
  does not exist, the attempt itself is the evidence.
* Removing the decoy: it would tell the attacker that they were detected.
* Mapping a login attempt with the decoy account to Valid Accounts (T1078): the account does not
  exist, so it is not a valid account; it is the use of unsecured credentials found in a file
  (T1552.001).
