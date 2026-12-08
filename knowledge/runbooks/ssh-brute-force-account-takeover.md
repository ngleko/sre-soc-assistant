---
id: ssh-brute-force-account-takeover
title: SSH brute force and account takeover
techniques: [T1110.001, T1110.003, T1078, T1021.004, T1098.004]
---

# SSH brute force and account takeover

## When to use

Many failed SSH logins from one source (invalid users, then a real account), especially when
they are **followed by a successful login** from the same address (Wazuh rule 40112). A brute
force without a success is noise to rate-limit; a success after failures is a probable account
takeover and must be handled as a compromise.

## Triage

* Confirm the success: find the `Accepted password` / `Accepted publickey` line, the account and
  the source address. Check whether that address ever logged in before (first time seen = worse).
* List what the session did: `sudo` commands, files created or changed (FIM), crontab edits,
  new `authorized_keys`, outbound connections from the host during and after the session.
* Check whether the account is privileged (sudo rights, deploy keys, access to data).
* Look for the same source address on other hosts and other services: a takeover is rarely the
  last step.
* Check the account's password policy: a guessable password on an internet-facing SSH server is
  the root cause to fix, not only the attacker.

## Containment

* Lock the compromised account (`usermod -L <user>`, `chage -E0 <user>`) and kill its sessions
  (`loginctl terminate-user <user>` or `pkill -KILL -u <user>`).
* Block the source address at the firewall or security group, on every exposed host.
* Remove any SSH key the attacker added (`~/.ssh/authorized_keys`): otherwise locking the
  password does not lock the attacker out.
* If the account had sudo rights, treat the host as fully compromised: isolate it from the
  network while keeping it running for evidence.

## Eradication

* Rotate every secret the account could read: its password, its SSH keys, deploy tokens,
  database credentials stored on the host.
* Review and revert persistence: crontabs, systemd units, shell profiles, new binaries in
  hidden directories.
* Rebuild the host from a trusted image if root was obtained; cleaning a root-compromised host
  in place cannot be trusted.

## Recovery

* Re-enable the account with a new strong credential, ideally key-only authentication
  (`PasswordAuthentication no`) and MFA for interactive access.
* Restrict SSH exposure: VPN or bastion only, `AllowUsers`, rate limiting (fail2ban, Wazuh
  active response with a short block).
* Watch the account and the source address for 30 days.

## Pitfalls

* Usernames tried in failed logins are attacker input, not real accounts: do not lock or alert
  on them as if they were users.
* Blocking only the IP is not enough: attackers rotate addresses; the credential is what counts.
* Do not wipe the host before collecting evidence (memory, logs, the attacker's files).
