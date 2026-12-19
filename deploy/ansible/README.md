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
| SSH host keys | trusted on first use | learnt from the VMs' own network (`deploy/scripts/known-hosts.sh`) |

## Who runs this, from where

Ansible runs from a **control node**: an administrator's machine or a fleet-management server.
Whoever runs these playbooks is root on every agent, so the control node is as sensitive as a
domain controller. It is **never socassist's server**: socassist reads alerts and, after a human
approves, asks the Wazuh API for an action on the agents in its scope. It holds no SSH key to
the fleet. Windows and macOS fleets usually go through Intune, SCCM or Jamf instead (see the
handbook); the settings below are the same.

## 1. Prepare the control node

```bash
python3 -m pip install --user "ansible-core>=2.16"       # or your distribution's package
cd deploy/ansible
ansible-galaxy role install -r requirements.yml -p vendor
ansible-galaxy collection install -r requirements.yml -p vendor/collections
```

**Inventory.** Terraform writes `inventories/proxmox/hosts.yml` (see
[deploy/terraform/proxmox](../terraform/proxmox/)). Otherwise copy `inventories/example/` to
`inventories/<name>/` and describe your hosts: group `wazuh` (one node), group `agents`, and
for each agent its `socassist_agent_profile` and, if it should, `socassist_active_response`.
`inventories/*` other than `example` are git-ignored: they describe your network.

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
`vault_wazuh_indexer_admin_password`. Its certificate is signed by the CA in
`artifacts/<name>/certs/`: import `root-ca.pem` into your browser, or replace the certificate
with your company's.

**Open the manager's ports to the agents only**: 1514 (events) and 1515 (enrolment) from the
agents' networks; 443 (dashboard) and 55000 (API) from the analysts' and socassist's addresses.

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

## 4. Check

```bash
ansible-playbook --syntax-check -i inventories/example/hosts.yml playbooks/*.yml
ansible-lint playbooks/
```

These run in CI. A full test needs VMs: [deploy/terraform/proxmox](../terraform/proxmox/).
