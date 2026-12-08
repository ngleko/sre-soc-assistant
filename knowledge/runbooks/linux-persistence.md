---
id: linux-persistence
title: Linux persistence (SSH keys, cron, hidden files)
techniques: [T1098.004, T1053.003, T1543.002, T1546.004, T1564.001, T1036.005]
---

# Linux persistence (SSH keys, cron, hidden files)

## When to use

An attacker made sure to come back: a new public key in `~/.ssh/authorized_keys` (T1098.004), a
crontab replaced or a cron job added (T1053.003), a new systemd unit (T1543.002), a modified
shell profile (T1546.004), or a program stored in a hidden directory (T1564.001) and often
named like a system process (T1036.005).

## Triage

* For each change, collect who made it (account, session), when, and the content: the key's
  comment and fingerprint, the cron line, the unit's `ExecStart`.
* Check the program the persistence points to: path, hash, owner, whether its name imitates a
  kernel thread or a daemon while living in a user or application directory.
* List every persistence location on the host, not only the one that alerted: attackers usually
  install more than one.

## Containment

* Remove the attacker's SSH key (keep a copy) and disable the cron entry or unit.
* Lock the account used to install them until its credentials are rotated.

## Eradication

* Delete the program and its hidden directory after hashing them.
* Compare crontabs, units, profiles and `authorized_keys` with the configuration management
  baseline, and restore the baseline.

## Recovery

* Manage `authorized_keys` and crontabs through configuration management so that drift is
  detected and reverted.
* Keep file-integrity monitoring on these locations in real time.

## Pitfalls

* Removing the key but not the cron job (or the opposite).
* Trusting a process name: `kworkerd` with a file on disk is not a kernel thread.
