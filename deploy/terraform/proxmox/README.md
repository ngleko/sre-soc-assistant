# VMs on Proxmox VE with Terraform

Creates the machines of a socassist lab or test bench on a Proxmox VE node: a Wazuh server,
hosts to watch (agents) and, if wanted, the socassist server. Terraform only makes the VMs;
Ansible ([deploy/ansible](../../ansible/)) installs and hardens what runs on them.

```text
Proxmox host ──(terraform, API token limited to one pool)──► VMs cloned from a cloud template
     │                                                         │
     └──(ssh jump, host keys learnt from the host itself)─────► Ansible: Wazuh, agents, socassist
```

## 1. Prepare Proxmox once (as root, on the Proxmox host)

Terraform never uses root. It gets an account that may manage VMs **in one pool only**: it
cannot see, stop or delete any other VM, user or setting of the host.

```bash
pveum pool add socassist-lab --comment "socassist IaC test VMs (Terraform)"
pveum role add SocassistIaC --privs "VM.Allocate,VM.Clone,VM.Audit,VM.PowerMgmt,VM.Config.CDROM,VM.Config.CPU,VM.Config.Cloudinit,VM.Config.Disk,VM.Config.HWType,VM.Config.Memory,VM.Config.Network,VM.Config.Options,VM.GuestAgent.Audit,Datastore.AllocateSpace,Datastore.Audit,SDN.Use,Pool.Audit"
pveum role add SocassistIaCNode --privs "Sys.Audit"
pveum user add terraform@pve --comment "socassist IaC (Terraform), pool socassist-lab only"
pveum acl modify /pool/socassist-lab --users terraform@pve --roles SocassistIaC
pveum acl modify /storage/local-lvm --users terraform@pve --roles SocassistIaC
pveum acl modify /sdn/zones/localnetwork/vmbr0 --users terraform@pve --roles SocassistIaC
pveum acl modify /nodes/<node> --users terraform@pve --roles SocassistIaCNode
pveum user token add terraform@pve socassist --privsep 0 --comment "Terraform, socassist-lab"
```

The last command prints the token's secret **once**: keep it in your secret store (or a mode-600
file outside git). Check what the account can reach: `pveum user permissions terraform@pve`.
Adapt `local-lvm` (the VMs' storage) and `vmbr0` (their bridge) to your node.

**The bridge.** Put the VMs on an isolated or NAT network, not on the office LAN: the Wazuh
dashboard and the agents' ports must not be reachable by everyone. Ansible reaches them through
an SSH jump host on that network (the Proxmox host in a lab, a bastion in a company).

### The template: an official cloud image, verified

```bash
D=/var/lib/vz/import/socassist; mkdir -p $D; cd $D
B=https://cloud-images.ubuntu.com/noble/current
wget -q $B/SHA256SUMS $B/SHA256SUMS.gpg $B/noble-server-cloudimg-amd64.img
export GNUPGHOME=$(mktemp -d)
gpg --keyserver hkps://keyserver.ubuntu.com --recv-keys D2EB44626FDDC30B513D5BB71A5D6C4C7DB87C81
gpg --verify SHA256SUMS.gpg SHA256SUMS             # "Good signature" from Ubuntu's image key
grep ' \*\?noble-server-cloudimg-amd64.img$' SHA256SUMS | sha256sum -c -    # OK

qm create 9000 --name ubuntu-2404-cloud --pool socassist-lab --ostype l26 --machine q35 \
  --bios ovmf --efidisk0 local-lvm:0,efitype=4m,pre-enrolled-keys=0 --cpu host --cores 2 \
  --memory 2048 --scsihw virtio-scsi-single \
  --scsi0 local-lvm:0,import-from=$D/noble-server-cloudimg-amd64.img,discard=on,ssd=1 \
  --ide2 local-lvm:cloudinit --boot order=scsi0 --serial0 socket --vga serial0 \
  --net0 virtio,bridge=vmbr0 --agent enabled=0
qm template 9000 && rm -f $D/noble-server-cloudimg-amd64.img
```

Never build a template from an image whose signature you have not checked: every VM inherits it.

### Windows template (optional: to test the Windows agent package)

Windows has no cloud image: each VM installs from Microsoft's ISO, unattended. The template is a
blank VM (UEFI with Secure Boot keys, TPM 2.0, empty disk). The ISOs go in an ISO storage:

```bash
cd /var/lib/vz/template/iso
curl -fL -o win11-ent-eval.iso "<the Windows 11 Enterprise evaluation link, from Microsoft's Evaluation Center>"
echo "<SHA-256 published on that page>  win11-ent-eval.iso" | sha256sum -c -
curl -fL -o virtio-win.iso https://fedorapeople.org/groups/virt/virtio-win/direct-downloads/stable-virtio/virtio-win.iso

qm create 9001 --name windows-11-blank --pool socassist-lab --machine q35 --bios ovmf \
  --ostype win11 --cpu host --cores 2 --memory 4096 --scsihw virtio-scsi-single \
  --efidisk0 local-lvm:1,efitype=4m,pre-enrolled-keys=1 --tpmstate0 local-lvm:1,version=v2.0 \
  --scsi0 local-lvm:64,discard=on,ssd=1,iothread=1 --net0 virtio,bridge=vmbr0 --agent 0
qm template 9001
```

Then, after `terraform apply`, `deploy/scripts/windows-answer-iso.sh upload|boot|remove <name>`
(`WINDOWS_ISO` and `VIRTIO_ISO` name the ISOs if they are not `local:iso/…`). About 30 minutes
until SSH answers, from the admin networks only and by key: the first logon fetches the OpenSSH
server from Windows Update. The package itself: [deploy/windows/](../../windows/README.md).

### Undo

```bash
qm destroy 9000                      # and the test VMs, after terraform destroy
pveum user token remove terraform@pve socassist
pveum user delete terraform@pve
pveum role delete SocassistIaC && pveum role delete SocassistIaCNode
pveum pool delete socassist-lab
```

## 2. Create the VMs (on your machine)

```bash
cd deploy/terraform/proxmox
cp terraform.tfvars.example terraform.tfvars      # git-ignored: your node, network, VMs, key
ssh-keygen -t ed25519 -f ~/.ssh/socassist_lab_ed25519   # the VMs' admin key (put .pub in tfvars)
export PROXMOX_VE_ENDPOINT=https://<proxmox>:8006/
export PROXMOX_VE_API_TOKEN='terraform@pve!socassist=<secret>'   # from your secret store
terraform init                      # providers at the pinned versions, checked against the lock file
terraform plan -out tf.plan         # read it: what will be created, changed, destroyed
terraform apply tf.plan
../../scripts/known-hosts.sh ../../ansible/inventories/proxmox/hosts.yml <jump host>
```

| Setting | |
|---|---|
| `vms` | name → id, role (`wazuh`, `agents`, `socassist`), address, cores, memory, disk |
| `network` | prefix, gateway, DNS. Some networks block public DNS: use the one they give |
| `ssh_jump` | how to reach the bridge (`root@proxmox`, a bastion) |
| `insecure_tls` | `true` only for Proxmox's self-signed certificate in a lab |

Each VM gets one account (`socadmin`, sudo) reachable **by key only**: no password, and root
cannot log in with a password. Terraform writes the Ansible inventory
(`deploy/ansible/inventories/proxmox/hosts.yml`, mode 600, git-ignored).

**Host keys.** `known-hosts.sh` learns each VM's SSH key by scanning it **from the jump host**,
on the VMs' own network, instead of trusting whatever answers the first connection. If a key
later changes, find out why before accepting it. cloud-init regenerates a VM's host keys when
its cloud-init data changes; that is why Terraform ignores later changes to that data
(`lifecycle.ignore_changes`): such a change goes through Ansible, and a changed key stays an
alarm.

## 3. State and secrets

* **The state** (`terraform.tfstate`) lists every VM and its settings; it is git-ignored. In a
  team, keep it in a remote backend that encrypts and locks it (an S3-compatible bucket with
  encryption and versioning, Terraform Cloud, GitLab), readable by the infrastructure team only.
  On one machine, it holds secrets in clear (the Windows VMs' administrator password among
  them) and Terraform writes it with your umask: keep it for you alone, `chmod 600
  terraform.tfstate* terraform.tfstate.d/*/*` and `chmod 700 terraform.tfstate.d`, or run
  Terraform with `umask 077`.
* **The token** never goes in a `.tf` or `.tfvars` file: the environment, from a secret store.
* **Versions**: Terraform's providers are pinned, and `.terraform.lock.hcl` (committed) records
  their checksums for Linux, macOS and Windows: `terraform init` refuses a provider that differs.

### Several Proxmox hosts

One state per host, in a **workspace**, and one variables file per host (`*.tfvars` is
git-ignored, the examples excepted):

```bash
terraform workspace new site-b            # its state: terraform.tfstate.d/site-b/
terraform plan -var-file=site-b.tfvars -out tf.plan
```

Give each host its own `inventory_path` (`../../ansible/inventories/site-b/hosts.yml`): Ansible
then keeps its certificates in `artifacts/site-b/`, and its vault is that inventory's. A token,
a pool and the templates are made on each host (section 1); the template ids are variables
(`template_id`, `windows_template_id`) when the usual ones are taken. `terraform.tfvars` is read
in every workspace, before the `-var-file`: keep it for one host only, or rename it.

## 4. Tear down

```bash
../../scripts/known-hosts.sh --forget ../../ansible/inventories/proxmox/hosts.yml
terraform destroy        # the VMs of this state only; the template and the pool stay
```

Forget the VMs' host keys first (`destroy` deletes the inventory that lists them): the next VMs
on the same addresses would otherwise be refused, rightly, as impostors.
