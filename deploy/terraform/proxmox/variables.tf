variable "node" {
  description = "Proxmox node that hosts the VMs."
  type        = string
}

variable "pool" {
  description = "Resource pool the VMs live in: the only place the Terraform account may act."
  type        = string
  default     = "socassist-lab"
}

variable "template_id" {
  description = "VM id of the cloud-init template to clone (README.md, \"Template\")."
  type        = number
  default     = 9000
}

variable "datastore" {
  description = "Storage for the VMs' disks."
  type        = string
  default     = "local-lvm"
}

variable "bridge" {
  description = "Bridge the VMs are attached to: an isolated or NAT network, not the office LAN."
  type        = string
  default     = "vmbr0"
}

variable "network" {
  description = "The bridge's network: CIDR prefix length, gateway and DNS servers."
  type = object({
    prefix  = number
    gateway = string
    dns     = list(string)
  })
}

variable "ssh_public_keys" {
  description = "Public keys allowed to log in as var.admin_user (passwords stay disabled)."
  type        = list(string)
}

variable "admin_user" {
  description = "The account cloud-init creates on each VM, with sudo, for Ansible."
  type        = string
  default     = "socadmin"
}

variable "insecure_tls" {
  description = "Accept Proxmox's self-signed certificate. Keep false where Proxmox has a real one."
  type        = bool
  default     = false
}

variable "vms" {
  description = <<-EOT
    The VMs, by name. role is the Ansible group (wazuh, socassist, agents), id the VM id.
    Sizes: wazuh needs 4 cores, 8 GiB and 50 GiB at least (indexer, manager and dashboard on
    one node); an agent host 1 core and 1 GiB; socassist 2 cores and 2 GiB with a remote model.
  EOT
  type = map(object({
    id      = number
    role    = string
    address = string
    cores   = number
    memory  = number # MiB
    disk    = number # GiB
  }))
  validation {
    condition     = alltrue([for vm in values(var.vms) : contains(["wazuh", "socassist", "agents"], vm.role)])
    error_message = "role must be wazuh, socassist or agents."
  }
}

variable "inventory_path" {
  description = "Where to write the Ansible inventory of these VMs (git-ignored)."
  type        = string
  default     = "../../ansible/inventories/proxmox/hosts.yml"
}

variable "ssh_jump" {
  description = "An SSH jump host to reach the bridge's network (user@host), or empty."
  type        = string
  default     = ""
}
