# Wazuh and its agents with Ansible

Installs a single-node Wazuh (indexer, manager, dashboard) and its agents with **Wazuh's
official roles** ([wazuh-ansible](https://github.com/wazuh/wazuh-ansible), pinned to the commit
of tag v4.14.11), plus what a company needs on top:

| | Wazuh's roles alone | With these playbooks |
|---|---|---|
| Passwords | `changeme`, `wazuh`, `wazuh-wui` | from an encrypted vault; refused if default, weak or reused |
| Agent enrolment | anyone reaching port 1515; a self-signed manager certificate agents cannot check | a password, and the agent checks the manager's certificate, signed by a dedicated enrolment CA, before sending it |
| Enrolment password | stays on every agent | removed once the agent has its key |
| Active response | on | **off**, unless the host is opted in (`socassist_active_response: true`) |
| Profiles | none | `server`, `workstation`: the agent's Wazuh group and what it collects |
| Agent resources | uncapped | low CPU and I/O priority, memory capped at 400 MiB |
| Wazuh's package key | downloaded, never checked | checked against its pinned fingerprint before apt trusts it |
| Wazuh node's ports | open to all | a default-deny firewall: each port to whoever needs it only, loaded with an automatic rollback |
| Event archives | off | on (socassist reads the events no rule matched) |
| SSH host keys | trusted on first use | learnt from the VMs' own network (`deploy/scripts/known-hosts.sh`) |

## Who runs this, from where

Ansible runs from a **control node**: an administrator's machine or a fleet-management server.
Whoever runs these playbooks is root on every agent, so the control node is as sensitive as a
domain controller. It is **never socassist's server**: socassist reads alerts and, after a human
approves, asks the Wazuh API for an action on the agents in its scope. It holds no SSH key to
the fleet. Windows fleets usually go through Intune, SCCM or a GPO instead, with the package in
[deploy/windows/](../windows/README.md); macOS ones through Jamf. The settings are the same.

## 1. Prepare the control node

```bash
python3 -m pip install --user "ansible-core>=2.16"       # or your distribution's package
cd deploy/ansible
ansible-galaxy role install --no-deps -r requirements.yml -p vendor
ansible-galaxy collection install --no-deps -r requirements.yml -p vendor/collections
```

**Inventory.** Terraform writes `inventories/proxmox/hosts.yml` (see
[deploy/terraform/proxmox](../terraform/proxmox/)). Otherwise copy `inventories/example/` to
`inventories/<name>/` and describe your hosts: group `wazuh` (one node), group `agents`, and
for each agent its `socassist_agent_profile` and, if it should, `socassist_active_response`.
`inventories/*` other than `example` are git-ignored: they describe your network.

**Settings.** Every setting and its default is in
[roles/socassist/defaults/main.yml](roles/socassist/defaults/main.yml), with what it does. Set
yours in the inventory (`group_vars/`, `host_vars/` or `hosts.yml`): role defaults have the
lowest precedence in Ansible, so the inventory always wins. (A default in a playbook's
`group_vars/all` would silently beat your inventory's `group_vars/all`.)

**Secrets.** One vault per inventory, encrypted, its password outside the repository:

```bash
install -d -m 700 ~/.config/socassist
(umask 077; openssl rand -base64 32 > ~/.config/socassist/vault-pass-<name>)
cp inventories/example/group_vars/all/vault.yml.example inventories/<name>/group_vars/all/vault.yml
$EDITOR inventories/<name>/group_vars/all/vault.yml       # one `openssl rand -base64 24` each
ansible-vault encrypt --vault-password-file ~/.config/socassist/vault-pass-<name> \
  inventories/<name>/group_vars/all/vault.yml
```

In a team, keep the vault password in your secret manager (and use
`--vault-password-file` with a script that fetches it), not in a file on a laptop.

**Host keys.** Learn them from the hosts' own network before the first connection:

```bash
../scripts/known-hosts.sh inventories/<name>/hosts.yml <jump host>
```

## 2. Install Wazuh

```bash
V="--vault-password-file ~/.config/socassist/vault-pass-<name>"
ansible-playbook -i inventories/<name>/hosts.yml $V playbooks/wazuh.yml
```

About 15 minutes. The node needs 4 cores, 8 GiB and 50 GiB at least. The certificates of the
Wazuh nodes are generated on the control node, in `artifacts/<name>/` (mode 700, git-ignored):
it holds private keys, so back it up like the vault. It also holds the **enrolment CA**
(`enrolment-ca.pem` and its key), separate from the indexer's CA: it signs the certificate the
manager shows enrolling agents, for the manager's address and name, and agents trust it alone.
With your own PKI, put your CA's certificate there as `enrolment-ca.pem` and your manager's
certificate and key as `manager-enrolment.pem` and `manager-enrolment.key` before running the
playbook: it then uses them and creates nothing.

The dashboard is on `https://<wazuh node>/`, user `admin` and the vault's
`vault_wazuh_indexer_admin_password`, from an admin network. Its certificate is signed by the CA in
`artifacts/<name>/certs/`: import `root-ca.pem` into your browser, or replace the certificate
with your company's.

**The node's firewall** (nftables, default deny) admits only the flows of the deployment guide:

| Port | From |
|---|---|
| 22 (SSH), 443 (dashboard) | `socassist_admin_networks`: required, or the play stops before installing |
| 1514 (events), 1515 (enrolment) | the hosts of the `agents` group, and `socassist_agent_networks` |
| 9200 (indexer), 55000 (API) | the hosts of the `socassist` group |

The indexer listens on the node's private address (its certificate names it) so that socassist's
server can read it; nobody else gets through. A firewall change on a remote host can lock its
administrators out, so the rules are loaded with a dead man's switch: the previous ones come
back by themselves after 2 minutes unless Ansible reconnects, on a new connection, through the
new ones. Refused packets are logged (`journalctl -k | grep socassist-wazuh`), ten a minute at
most.

**SSH, on every host the playbooks harden** (the Wazuh node and socassist's server always,
agents on request, see below): a drop-in, `/etc/ssh/sshd_config.d/10-socassist.conf`, checked
with `sshd -t` before sshd reloads. Keys only, no root login (Ansible itself must log in as an
administrator with sudo, which the play checks first), no X11, agent or TCP forwarding
(`socassist_ssh_allow_tcp_forwarding: true` gives `ssh -L` back), three tries per connection,
idle sessions closed after 10 minutes, and the post-quantum key exchange first
(`sntrup761x25519`, OpenSSH 9.0 or later; X25519 stays for older clients).

## 3. Install the agents

```bash
ansible-playbook -i inventories/<name>/hosts.yml $V playbooks/agents.yml
ansible-playbook -i inventories/<name>/hosts.yml $V playbooks/agents.yml --limit web-01   # one host
```

Each agent enrols under its inventory name, in its profile's group, checks the manager's
certificate, then the enrolment password is removed. Run the playbook again to change a host:
it does not enrol twice.

| Profile | Collects |
|---|---|
| `server` | system journal (or syslog files), packages, file integrity, inventory with processes |
| `workstation` | the same without the list of running processes: their command lines say what people do |

**Active response.** Off by default. To let the manager act on a host (block an address,
disable an account), set `socassist_active_response: true` for that host and run the playbook.
socassist will still act only on the agents in its own scope, after a human approves: two
locks, held by two teams.

The host's choice wins. Tested with Wazuh 4.14.11: an agent with active response off, in a
group whose `agent.conf` turns it on, refuses a block sent by the manager (no firewall rule);
the same block, once the host allows it, is applied. Whoever controls the manager therefore
cannot run commands on a host the inventory keeps off. Leave it off on the Wazuh node, VPN servers, jump hosts and analysts'
machines. Remove an agent from the fleet: `/var/ossec/bin/manage_agents -r <id>` on the manager,
then uninstall the package from the host.

**Hardening the host itself** (`socassist_agent_host_hardening: true`, off by default: an agent
is someone else's server, and its owners may already manage SSH and the firewall). It applies
the SSH settings above and a host firewall: inbound SSH from `socassist_admin_networks`, the
ports listed in `socassist_host_open_tcp` (a web server's `[80, 443]`) from anyone, nothing
else. The firewall is a table of its own (`inet socassist_host`), loaded at boot by
`socassist-firewall.service` after the host's nftables: the host's own rules, Docker's and
Wazuh's active-response blocks stay untouched, and `/etc/nftables.conf` is not rewritten. It
can only add restrictions (a packet must pass every input chain), and it goes in with the same
2-minute dead man's switch as the Wazuh node's.

### Agents elsewhere (over NetBird)

A server outside the Wazuh node's network (a cloud VM, a remote office) reaches it over a
[NetBird](https://netbird.io) overlay you run. The node joins as an ordinary peer, routes
nothing, takes no DNS and no routes; its own firewall still decides, and admits the remote
agents on the event port (1514) only: no enrolment port, keys go over SSH.

1. In NetBird: a single-use, non-ephemeral setup key for the node; groups for the node and for
   the remote agents; one policy, from the agents' group to the node's, TCP 1514, one way.
2. In the inventory: `socassist_netbird_management_url: "https://netbird.example"`, then
   `SOCASSIST_NETBIRD_SETUP_KEY=<key> ansible-playbook ... playbooks/wazuh.yml`. The client
   comes from NetBird's release, pinned and checked by SHA-256 (`socassist_netbird_version`, to
   match your server's version); the key is read from a root-only file, then shredded. The
   last task prints the node's overlay address.
3. On the remote server: the NetBird client with its own single-use key and `--block-inbound`
   (it only sends), then the Wazuh agent pointed at the node's overlay address, port 1514,
   with a key made by `manage_agents -a any -n <name>` on the node and copied over SSH.
4. In the inventory: `socassist_remote_agents: ["<agent's overlay address>"]`, and run
   `wazuh.yml` again (from `--start-at-task "Firewall | nftables"` is enough): the rules are
   applied with the usual two-minute rollback.

Keep such agents observe-only when they run critical services (a VPN server, a bastion).

## 4. Install socassist

On its own server (group `socassist`), never on the Wazuh node: a compromised assistant must not
mean a compromised SIEM.

```bash
ansible-playbook -i inventories/<name>/hosts.yml $V playbooks/socassist.yml
```

It does by hand what the [deployment guide](../../docs/deployment.md) describes, sections 4 and 6:

* **on Wazuh**: the read-only indexer account `socassist-reader` (read on `wazuh-alerts-*` and
  `wazuh-archives-*`, nothing else) and socassist's rules (decoys, hidden cron, the executor's
  confirmations);
* **on its server**: the `socassist` system account (no shell); the code of one commit
  (`socassist_git_ref`: a release tag in production), archived by git on the control node, owned
  by root in `/opt/socassist-releases/<commit>`, with `/opt/socassist` pointing at the active
  one; its locked dependencies (`uv sync --frozen`, uv pinned and checked by checksum, the
  system's Python); the settings in `/etc/socassist/socassist.env` (mode 640, root:socassist),
  **production mode first**, secrets from the vault; the hardened units; the `soca` command.

Then it runs `soca doctor` and prints what is still missing. **It starts nothing** until you set
`socassist_services_enabled: true`, once doctor is clean: the guide's staged roll-out (section
8). It does not seal the knowledge base either: read the runbooks, run `soca kb seal` (as root,
see the guide), and put the digest in `socassist_kb_manifest_sha256`.

**What socassist may act on.** Its executor uses a Wazuh API account, `soc-assistant`, allowed
to read and to run active responses on the agents in its scope, and nothing else (not the
manager, no rules, no users). The scope is the inventory: `socassist_executor_scope: true` on a
host of the `agents` group. The playbook applies it on the Wazuh node with the administrator's
credential from the vault, so that credential never reaches socassist's server, which reads
attacker-controlled data; every change of scope goes through the inventory, so through review
and history. With no host in scope, the account is deleted.

An action needs three things, owned by different decisions:

| Lock | Where | Set by |
|---|---|---|
| The host accepts active response | `socassist_active_response: true` (the agent's own setting) | the host's owner |
| socassist may act on the host | `socassist_executor_scope: true` (the API account's scope) | the SOC's lead, reviewed |
| The executor acts at all | `socassist_settings: {SOCA_RESPONSE_EXECUTOR: wazuh}` (otherwise dry run) | the SOC |

and then a human approval of each action in the war room. The API's own certificate names only
`localhost`; the playbook replaces it with one signed by the stack's CA for the node's address,
which socassist checks as it checks the indexer.

**Its server's host**: the SSH settings of section 2 and the host firewall of section 3 (SSH
from `socassist_admin_networks` only). socassist calls out, to Wazuh, the model and the chat;
the one other inbound flow is Mattermost's button calls, admitted on `SOCA_CHAT_PORT` (8090)
from `SOCA_CHAT_MATTERMOST_ADDRESS` alone when `socassist_settings` sets that address.

**Decoys** (`socassist_honeytoken_users`, `socassist_honeytoken_files`): choose names that exist
nowhere and keep them out of any shared repository: a published decoy is no decoy.

**Upgrade**: set `socassist_git_ref` to the new tag and run the playbook again: the new release
is installed beside the old one, then the link switches. **Roll back**: the previous tag.

## 5. Check

```bash
ansible-playbook --syntax-check -i inventories/example/hosts.yml playbooks/*.yml
ansible-lint playbooks/
```

These run in CI. A full test needs VMs: [deploy/terraform/proxmox](../terraform/proxmox/).

**Running a playbook again** is safe and changes none of our tasks. Wazuh's roles still report a
few changes each time (their package repositories, Filebeat's configuration, which this playbook
then sets back to shipping the archives: Filebeat restarts for a second).
