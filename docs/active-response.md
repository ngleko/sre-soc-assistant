# Deploying the active response on a Wazuh installation

This guide is for the team that runs Wazuh: it installs what the SOC assistant needs to **act**
on Linux agents once a person has approved, and nothing more. Without it, the assistant still
detects, triages and records decisions; approved actions are simply marked *manual*.

What the actions do, how they are checked and undone, and why each one is safe to automate is
in [response.md, section 5](response.md#5-executors-responseexecutorpy). This page is the
installation and operations side.

| | |
|---|---|
| Applies to | Wazuh 4.x manager and Linux agents (tested with 4.14) |
| Changes on the manager | two rules, one API account (role and two policies) |
| Changes on each agent | one script, one log file watched by the agent |
| Changes on the assistant's host | four settings |
| Reversible | yes: remove the script, the rules and the account |

## 1. How it fits together

```mermaid
sequenceDiagram
    autonumber
    participant A as Analysts (war room or CLI)
    participant S as socassist (executor)
    participant M as Wazuh manager API :55000
    participant G as Agent (soc-response)
    participant I as Wazuh indexer :9200
    A->>S: approve step (one or two people, per policy)
    S->>S: policy again, then validate the target
    S->>M: PUT /active-response (account soc-assistant, pinned TLS)
    M->>G: run soc-response <verb> on the incident's agents only
    G->>G: validate again, act, check its own result
    G->>M: log line "<verb> <target> active|removed|absent|failed|refused"
    M->>I: rule 100200 / 100201 alert
    S->>I: read the confirmation (account socassist-reader)
    S->>A: executed, or failed with "check by hand"; undo recorded
```

Two accounts, two services: the **indexer account** (`socassist-reader`) only reads events; the
**API account** (`soc-assistant`) only runs active responses on the agents it is given. Neither
can do the other's job, and neither is an administrator.

## 2. Prerequisites

On each Linux agent that may be acted on:

| Need | Why | Package (Debian/Ubuntu · RHEL family) |
|---|---|---|
| `jq` | read the request | `jq` · `jq` |
| `iptables` (legacy or nftables-backed) | block, isolate | `iptables` · `iptables-nft` |
| `usermod`, `getent` | disable, enable | `passwd` · `shadow-utils` |
| `ps`, `pgrep`, `tar`, `gzip`, `sha256sum` | evidence, quarantine | `procps`, `tar`, `coreutils` · `procps-ng`, `tar`, `coreutils` |

A host whose firewall is managed by another tool (firewalld, ufw, a cloud security group) still
works: the script inserts its own rules first and tags them `soc-assistant`. A host managed by
configuration management that rewrites iptables on every run will lose them: exclude the
`soc-assistant` rules and the `SOC-ISOLATE-*` chains there.

## 3. Install the script on the agents

```bash
sudo install -o root -g wazuh -m 0750 soc-response /var/ossec/active-response/bin/soc-response
sudo install -o root -g wazuh -m 0660 /dev/null /var/ossec/logs/soc-response.log
sudo systemctl restart wazuh-agent
```

Create the empty log **before** the agent watches it: a file that appears later is opened at its
end, and the report of the first action, written as the file is created, would be lost (the
action would run but never be confirmed).

Use your usual deployment tool (Ansible, Salt, a package) for a fleet; the file is
`lab/targets/agent/soc-response` in this repository. Check it is the same everywhere:
`sha256sum /var/ossec/active-response/bin/soc-response`.

Then make the agent ship the script's log. With Wazuh's centralised configuration, add to the
group's `agent.conf` on the manager (`/var/ossec/etc/shared/<group>/agent.conf`):

```xml
<agent_config os="Linux">
  <localfile>
    <log_format>syslog</log_format>
    <location>/var/ossec/logs/soc-response.log</location>
  </localfile>
</agent_config>
```

Active response must be enabled on the agent (`<active-response><disabled>no</disabled>` in its
`ossec.conf`, the default).

## 4. Configure the manager

**Rules.** Add the two rules of `lab/wazuh/config/wazuh_cluster/local_rules.xml` (ids 100200 and
100201, group `soc_assistant_response`) to `/var/ossec/etc/rules/local_rules.xml`, change the ids
if 100200–100201 are taken (then set them in `CONFIRM_RULES`, `response/executor.py`), check
them with `wazuh-logtest` against the lines in `lab/wazuh/rules-tests.tsv`, and restart the
manager.

**API account.** On the manager host, with the Wazuh admin API credentials:

```bash
lab/scripts/create-api-user.sh 004 007 012     # the agents the assistant may act on
```

It creates the role `soc_assistant` with two policies, `active-response:command` and
`agent:read`, on those agents only, and the user `soc-assistant`; the password goes to the
script's `.env` (mode 600), never to the terminal. Choose the list on purpose:

* include the servers the SOC is responsible for;
* **leave out** what must never be acted on automatically: the Wazuh servers themselves, VPN and
  identity servers, jump hosts, the analysts' machines, anything whose isolation would cut the
  responders off. Leaving an agent out is the strongest protection there is: the manager
  refuses the command whatever the assistant sends.

Run it again with a new list to change the scope; run it again with the same list to rotate the
password.

## 5. Configure the assistant

In the assistant's `.env` (or its secret store):

```bash
SOCA_RESPONSE_EXECUTOR=wazuh
SOCA_WAZUH_API_URL=https://<manager>:55000
SOCA_WAZUH_API_PASSWORD=<from step 4>
SOCA_WAZUH_API_CERT=.lab/wazuh-api.pem          # the API's certificate, pinned (make wazuh-api-cert)
# optional
SOCA_RESPONSE_AUTOMATED_KINDS=["collect_evidence","block_ip"]   # start small
SOCA_RESPONSE_PROTECTED_TARGETS=["host:vpn-01","user:svc-backup"]
SOCA_RESPONSE_TWO_PERSON_TARGETS=["host:db-prod-01"]
```

The indexer account (`SOCA_WAZUH_INDEXER_USER=socassist-reader`, `make wazuh-reader` in the lab)
is what reads the confirmations: without it, every action ends as *not confirmed*.

Recommended rollout: a week in `dry_run` (the war room shows what would run), then `wazuh` with
`collect_evidence` and `block_ip`, then the rest once the team trusts the confirmations.

## 6. Check the installation

From the manager host, ask one agent for the status of an address (changes nothing):

```bash
TOKEN=$(curl -s --cacert <api-cert> -u soc-assistant -X POST \
  "https://localhost:55000/security/user/authenticate?raw=true")   # asks for the password
curl -s --cacert <api-cert> -X PUT "https://localhost:55000/active-response?agents_list=004" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"command":"!soc-response","arguments":["status"],"alert":{"data":{"srcip":"203.0.113.1"}}}'
```

Within a minute, the agent's log reads `status 203.0.113.1 absent` and a rule 100200 alert with
the same line appears in the dashboard. If not: the script is missing or not executable (agent
log `/var/ossec/logs/ossec.log`), or the `localfile` is not applied (check the group).

## 7. Operations

**Where things are, on the agent**

| Path | Content | Keep |
|---|---|---|
| `/var/ossec/logs/soc-response.log` | one line per action | rotate with the agent's logs |
| `/var/ossec/var/soc-response/evidence/<host>-<UTC>.tar.gz` | evidence archives (hash in the log line) | copy to your evidence store, then delete per your retention policy |
| `/var/ossec/var/soc-response/quarantine/<sha256>` + `.meta` | quarantined files, mode 000 | until the incident is closed; may be malware: never open on the host |
| `/var/ossec/var/soc-response/account.<name>.expiry` | the expiry date to restore | removed by `enable` |

Evidence archives contain personal data (account names, addresses, command lines, log lines):
treat them as such (access limited to the responders, retention period, deletion).

**Break-glass: undo by hand.** If the assistant is unavailable, run the undo as root on the
agent; the line it writes reaches the SIEM like any other:

```bash
echo '{"parameters":{"extra_args":["release"],"alert":{"data":{"host":"srv-01"}}}}' \
  | sudo /var/ossec/active-response/bin/soc-response
# unblock: {"srcip":"203.0.113.45"} · enable: {"dstuser":"deploy"} · restore: {"file":"/path"}
```

and, as a last resort for an isolated host whose agent lost the manager (console access):
`iptables -D INPUT -j SOC-ISOLATE-IN; iptables -D OUTPUT -j SOC-ISOLATE-OUT`.

**Upgrades.** Replace the script on every agent at once (the format of its log line is what the
assistant and the rules read; changes to it are announced in the changelog).

## 8. Limits

* **Linux agents only.** Windows and macOS agents get no `soc-response`; their actions stay
  manual.
* **Isolation keeps the manager reachable, nothing else**: no DNS, no time sync, no backups, no
  monitoring other than Wazuh. The manager address must be one the agent reaches directly (an
  address or a name resolved before the cut; not through a proxy). On a cloud VM, make sure a
  console access exists before isolating.
* **Disabling an account** stops new logins; it does not end running sessions (killing them
  destroys volatile evidence: approve a `kill_process` step after the evidence is collected).
  Accounts from a directory (LDAP, AD, SSO) must be disabled there; the script acts on local
  accounts only, uid 1000 and above.
* **Quarantine** moves one file; a running process keeps it open. Look at what started it
  (evidence archive) before restoring anything.
* **Evidence** is a triage collection, not a forensic image: memory and full disk acquisition
  need dedicated tools.
* **Firewall rules** do not survive a reboot (by design: a mistaken block or isolation clears
  itself); re-run the action after a reboot if the incident is still open. An intruder with root
  on the host can remove them too: containment on the host is a first step, not a guarantee;
  block at the network edge as well for anything serious.
