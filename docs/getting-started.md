# Getting started, from zero

This guide takes you from an empty machine to socassist running, in order, with a check after
each step. Pick the goal that matches yours. Each one starts where the previous one ends, so
you can stop at any of them.

| Goal | What you get | Time | You need |
|---|---|---|---|
| **A. Try it** | the whole product on recorded attacks: detection, triage by a model, war room, report | 30 min | a laptop, a model (local or hosted), Docker for the war room |
| **B. A lab of your own** | a real Wazuh watching real hosts, attacks you replay, socassist on its own server | half a day | a Proxmox VE host (or VMs made by other means), a control node |
| **C. A company deployment** | socassist on your existing Wazuh, in production mode, rolled out in stages | a few days, with reviews | your Wazuh, a server for socassist, a model server, Mattermost |

Words used below: **Wazuh** is the SIEM (it collects the logs and raises the alerts). An
**agent** is the Wazuh program on each watched host. The **control node** is the
administrator's machine that runs Ansible. The **war room** is the Mattermost team where people
decide. The [handbook](handbook.md) explains all of this from scratch.

---

## A. Try it (30 minutes)

### A1. Install the tools

| Tool | Check |
|---|---|
| `git`, `make` | `git --version`, `make --version` |
| [uv](https://docs.astral.sh/uv/getting-started/installation/) (it installs Python 3.12 by itself) | `uv --version` |
| Docker with Compose, for the war room only | `docker compose version` |

### A2. Get the code

```bash
git clone https://github.com/ngleko/sre-soc-assistant.git && cd sre-soc-assistant
make install                       # locked dependencies and the pre-commit hooks
uv run socassist --version
```

To run a published release rather than `main`, check out its tag (`git checkout vX.Y.Z`), or
pull its signed image and verify it first ([deployment.md](deployment.md#verify-a-release)).

### A3. Choose a model

socassist needs a chat model that can answer in a given JSON format, with an 8k-token context.
Around 30 billion parameters triage well. Below that, expect weaker checks
([measurements](user-guide.md#2-prerequisites)).

| Option | When | Notes |
|---|---|---|
| **Ollama on this machine** | you have 32 GB of RAM (or a GPU) | `ollama pull <model>`; nothing leaves the machine |
| **Ollama or vLLM on a server** | the laptop is too small | reach it over a VPN or an SSH tunnel (`make tunnel`); never expose it on the Internet |
| **A hosted, OpenAI-compatible API** | no hardware to spare | **recorded or synthetic data only** until your company has approved that provider; socassist pseudonymises real data for hosted models anyway |

```bash
cp .env.example .env               # stays on this machine; git ignores it
$EDITOR .env                       # fill in ONE of the two model blocks
uv run socassist doctor --probe    # the model answers, in the expected format
```

### A4. Detect, then triage

```bash
uv run socassist incidents -f tests/fixtures/wazuh          # 54 alerts -> 3 incidents, no model
uv run socassist triage -f tests/fixtures/wazuh -i INC-0794e275
```

**Check:** three incidents, then a triage whose *Grounding* line shows how many of the model's
claims survived the check against the logs. On CPU, a triage takes a few minutes; on a GPU or a
hosted API, under a minute.

### A5. The war room

```bash
make demo                          # Mattermost on http://localhost:8065 and an incident's thread
```

Sign in as `alice` (analyst) or `carol` (lead). The passwords are in `lab/mattermost/.env`.
Approve or reject each step, ask `@socassist <question>` in the thread, then write the report
with the command `make demo` prints. `make chat-down` stops Mattermost.

**Check:** the thread shows a triage card; a click on *Approve* is answered in the thread and
recorded (`SOCA_DATA_DIR=.data/demo uv run socassist audit verify`).

To show the product to others, follow the [10-minute demo](demo.md).

---

## B. A lab of your own (half a day)

The lab is three Linux VMs and, if you want it, a Windows one:

| VM | Role | Size |
|---|---|---|
| Wazuh node | indexer, manager, dashboard | 4 cores, 8 GiB, 50 GiB |
| agent | a watched Linux server, where attacks are replayed | 2 cores, 2 GiB |
| socassist server | the assistant, as services | 2 cores, 4 GiB |
| Windows 11 (optional) | a watched workstation, to test the Windows package | 2 cores, 4 GiB |

The model runs on its own machine (step A3). If you already have VMs (another hypervisor, a
cloud), skip B1 and B2 and write the Ansible inventory by hand (B3).

### B1. Prepare Proxmox (once, as root on the Proxmox host)

Follow [deploy/terraform/proxmox, section 1](../deploy/terraform/proxmox/README.md#1-prepare-proxmox-once-as-root-on-the-proxmox-host):

1. a pool and an API token **limited to that pool** (Terraform never uses root);
2. a template from Ubuntu's official cloud image, **after checking its signature**;
3. a bridge for the VMs that is not the office LAN.

**Check:** `pveum user permissions terraform@pve` lists the pool, one storage, one bridge and
nothing else.

### B2. Create the VMs (on the control node)

Install [Terraform](https://developer.hashicorp.com/terraform/install) (or OpenTofu), then follow
[section 2](../deploy/terraform/proxmox/README.md#2-create-the-vms-on-your-machine):

```bash
cd deploy/terraform/proxmox
cp terraform.tfvars.example terraform.tfvars          # your node, network, VMs and SSH key
terraform init && terraform plan -out tf.plan         # read the plan before applying it
terraform apply tf.plan
../../scripts/known-hosts.sh ../../ansible/inventories/proxmox/hosts.yml <jump host>
```

**Check:** `ssh socadmin@<each VM>` works by key, through the jump host, without a host-key
prompt. The state file holds secrets: keep it mode 600 (section 3 of that guide).

### B3. Prepare Ansible (on the control node)

Follow [deploy/ansible, section 1](../deploy/ansible/README.md#1-prepare-the-control-node):
install `ansible-core`, the pinned Wazuh roles, the inventory that Terraform wrote (or yours),
**`socassist_admin_networks`** (the networks you administer from), and the vault with one
random secret per entry.

**Check:** `ansible -i inventories/<name>/hosts.yml wazuh:agents:socassist -m ping` (add the
`--vault-password-file` option) answers `pong` for every Linux host. Windows hosts answer
`ansible.windows.win_ping` instead, if Ansible reaches them at all.

### B4. Wazuh, then the agents

```bash
cd deploy/ansible
V="--vault-password-file ~/.config/socassist/vault-pass-<name>"
ansible-playbook -i inventories/<name>/hosts.yml $V playbooks/wazuh.yml     # ~15 minutes
ansible-playbook -i inventories/<name>/hosts.yml $V playbooks/agents.yml
```

**Check:**

- the dashboard answers on `https://<wazuh node>/` from an admin network, and only from there;
- every agent is *Active* (Wazuh → Agents, or `/var/ossec/bin/agent_control -l` on the node);
- the enrolment password is gone from the Linux agents (`/var/ossec/etc/authd.pass` absent).

Windows workstations go through your fleet tool:
[deploy/windows](../deploy/windows/README.md) (Intune, SCCM or a GPO).

### B5. socassist on its server

```bash
ansible-playbook -i inventories/<name>/hosts.yml $V playbooks/socassist.yml
```

It installs the code of one commit or tag, production mode first, with secrets from the vault.
It **starts nothing yet**. It ends with `soca doctor`.

**Check:** `ssh socadmin@<socassist server> sudo soca doctor` is clean except for what it says
is still to set (the model, the war room); `sudo soca health` answers *UNKNOWN, no service has
reported yet*, which is right at this stage. Then:

1. point `socassist_settings` at your model and your Mattermost
   ([deployment.md, section 7](deployment.md#7-configure));
2. seal the knowledge base (`soca kb seal`, see [deploy/ansible, section 4](../deploy/ansible/README.md#4-install-socassist));
3. set `socassist_services_enabled: true` and run the playbook again.

### B6. Play an attack

On the agent, replay one of the lab's scenarios ([lab/README.md](../lab/README.md)), or simply
fail ten SSH logins from another machine. Within a minute or two, `watch` opens a thread in
`~soc-incidents` with the triage.

**Check:** `ssh socadmin@<socassist server> sudo soca health` exits 0, and the thread is there.

---

## C. A company deployment

Do not start from the lab's settings. Read, in this order:

1. [deployment.md](deployment.md): what is deployed, sizing, **network flows**, the Wazuh
   accounts, production mode, and the **three-stage roll-out** (read only, then the war room,
   then actions);
2. the security checklist at the end of [deployment.md](deployment.md#10-security-checklist);
3. [active-response.md](active-response.md) before letting socassist act on any host.

Then follow B3 to B5 with your company's inventory, on your own Wazuh: `wazuh.yml` is for a new
Wazuh node only. On an existing Wazuh, create the read-only account and the rules as section 4 of
[deployment.md](deployment.md#4-prepare-wazuh) describes, and run `socassist.yml` alone.

Run each playbook with `--check --diff` first, review the output with a colleague, then apply.
Install a **release** (`socassist_git_ref: vX.Y.Z`), verified, never a branch.

---

## When it goes wrong

| Symptom | Likely cause | See |
|---|---|---|
| `doctor` says the model does not answer | wrong URL, tunnel or VPN down, model not pulled | [user-guide.md, section 5](user-guide.md#5-reaching-a-remote-model-server-or-lab) |
| TLS error towards the indexer | the CA of your Wazuh is not the one in `SOCA_WAZUH_CA_CERT` | [deployment.md](deployment.md#4-prepare-wazuh) |
| Ansible stops at the pre-flight check | a missing, default or reused secret in the vault | the message names it |
| SSH stops answering after `wazuh.yml` | `socassist_admin_networks` does not contain your address | wait two minutes: the previous firewall comes back by itself; fix the variable |
| An agent stays *Never connected* | port 1514 or 1515 blocked, wrong manager address | [deploy/ansible, section 3](../deploy/ansible/README.md#3-install-the-agents) |
| No thread in Mattermost | services not enabled, bot token, or the bot not in the channel | `soca chat check`, [war-room.md](war-room.md) |

Every command is in the manual: `man socassist`, or `socassist <command> --help`.
