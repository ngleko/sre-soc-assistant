---
id: cryptomining
title: Cryptomining (resource hijacking)
techniques: [T1496, T1036.005, T1053.003, T1564.001, T1105]
---

# Cryptomining (resource hijacking)

## When to use

Signs that a host is mining cryptocurrency for someone else: connections (or denied
connections) to mining pools, typically on stratum ports such as 3333, 4444, 5555 or 14444;
miner command-line options (`--donate-level`, `-o pool:port`, `stratum+tcp://`); sustained high
CPU; a new binary in a temporary or hidden directory started by cron.

## Triage

* Identify the process and its binary: path, owner, parent, start time, command line. Miners
  often hide behind names that imitate kernel threads (`kworkerd`, `kthreadd`, `kswapd0`) or
  system daemons: a "kernel thread" that has a file on disk in a user directory is masquerading
  (T1036.005).
* Find how it starts again: crontab entries (`crontab -l -u <user>`, `/etc/cron.*`), systemd
  units, `@reboot` lines. A program run by cron from a hidden directory is a strong sign.
* Find how it arrived: the account that created the file, the session that preceded it, any
  download (`curl`, `wget`) in the logs. Mining is usually the *payload* of an earlier
  intrusion (stolen credentials, exposed service): look for that intrusion.
* Check whether the egress proxy blocked the pool: if it did, the impact is CPU only; if not,
  look for the wallet in the command line for reporting.

## Containment

* Stop the process (`kill -STOP` first to preserve memory if forensics are needed, then
  `kill -KILL`).
* Disable the persistence entry (comment out the crontab line, `systemctl disable --now`).
* Block the pool domains and stratum ports at the egress proxy and firewall.
* Contain the account that installed it (see the account-takeover runbook).

## Eradication

* Remove the binary and its directory after hashing it (`sha256sum`) for intelligence.
* Remove every persistence mechanism found, and any SSH key added by the attacker.
* Close the initial access: rotate the stolen credential or patch the exploited service.

## Recovery

* Watch CPU and egress connections of the host for a week.
* Add the binary hash and pool domains to the local threat-intelligence feed.

## Pitfalls

* Killing the process without removing the cron entry: it is back within a minute.
* Treating mining as "only" a cost problem: the attacker who installed a miner can install
  anything else.
