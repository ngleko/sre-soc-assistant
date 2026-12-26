# Windows test VMs: a workstation enrolled in Intune (or SCCM) to test the Wazuh agent's
# Windows package the way a fleet receives it. Windows has no cloud image to clone: each VM
# installs from Microsoft's ISO, unattended, with an answer file on a second small ISO.
#
# Order: terraform apply (the VM, and the answer files under var.windows_answer_dir), then
#   deploy/scripts/windows-answer-iso.sh upload <name>   (the three ISOs attached)
#   deploy/scripts/windows-answer-iso.sh boot <name>     (Setup starts, about 20 minutes)
#   deploy/scripts/windows-answer-iso.sh remove <name>   (once SSH answers)
#
# The answer file holds the local administrator's password, so it is written git-ignored and
# mode 0600, uploaded by deploy/scripts/windows-answer-iso.sh, and removed again once Windows is
# installed (the script's --remove). Windows itself deletes its copy at first logon.

variable "windows_vms" {
  description = <<-EOT
    Windows VMs, by name (15 characters at most: a Windows computer name). mac is fixed so the
    answer file can give that adapter its static address. Windows 11 needs 2 cores, 4 GiB and
    64 GiB at least, a TPM 2.0 and Secure Boot, all provided here.
  EOT
  type = map(object({
    id      = number
    address = string
    mac     = string
    cores   = number
    memory  = number # MiB
    disk    = number # GiB
  }))
  default = {}
  validation {
    condition     = alltrue([for name in keys(var.windows_vms) : length(name) <= 15])
    error_message = "A Windows computer name has 15 characters at most."
  }
  validation {
    condition     = alltrue([for vm in values(var.windows_vms) : vm.memory >= 4096 && vm.disk >= 64])
    error_message = "Windows 11 needs 4096 MiB and 64 GiB at least."
  }
}

variable "windows_answer_dir" {
  description = "Where the answer files are written (git-ignored): one folder per VM."
  type        = string
  default     = "../../ansible/artifacts/proxmox/windows"
}

resource "random_password" "windows_admin" {
  for_each = var.windows_vms
  length   = 24
  special  = true
  # Characters an XML answer file and a console keyboard both take without trouble.
  override_special = "-_.:+="
  min_upper        = 2
  min_lower        = 2
  min_numeric      = 2
}

resource "local_sensitive_file" "autounattend" {
  for_each        = var.windows_vms
  filename        = "${var.windows_answer_dir}/${each.key}/autounattend.xml"
  file_permission = "0600"
  content = templatefile("${path.module}/autounattend.xml.tftpl", {
    computer_name  = each.key
    admin_user     = var.admin_user
    admin_password = random_password.windows_admin[each.key].result
    ssh_keys       = var.ssh_public_keys
    mac            = upper(replace(each.value.mac, ":", "-"))
    address        = each.value.address
    prefix         = var.network.prefix
    gateway        = var.network.gateway
    dns            = var.network.dns
    keyboard       = var.windows_keyboard
    image_index    = var.windows_image_index
  })
}

resource "local_file" "firstlogon" {
  for_each             = var.windows_vms
  filename             = "${var.windows_answer_dir}/${each.key}/firstlogon.ps1"
  file_permission      = "0600"
  directory_permission = "0700"
  content = templatefile("${path.module}/firstlogon.ps1.tftpl", {
    computer_name  = each.key
    ssh_keys       = var.ssh_public_keys
    admin_networks = var.windows_admin_networks
  })
}

variable "windows_admin_networks" {
  description = "Addresses allowed to reach the Windows VMs' SSH server (the jump host); nothing else is."
  type        = list(string)
  default     = []
}

variable "windows_template_id" {
  description = "VM id of the blank Windows template to clone (README.md, \"Windows template\")."
  type        = number
  default     = 9001
}

variable "windows_keyboard" {
  description = "Keyboard layout at the console (the menus stay in English), e.g. en-US or fr-FR."
  type        = string
  default     = "en-US"
}

variable "windows_image_index" {
  description = "Which image of the ISO's install.wim to install (1 on Microsoft's single-edition evaluation ISO)."
  type        = number
  default     = 1
}

resource "proxmox_virtual_environment_vm" "windows" {
  for_each = var.windows_vms

  name        = each.key
  vm_id       = each.value.id
  node_name   = var.node
  pool_id     = var.pool
  description = "socassist Windows agent test (Terraform: deploy/terraform/proxmox/windows.tf)"
  tags        = ["socassist", "agents", "windows"]

  # A blank template (UEFI with Microsoft's Secure Boot keys, a TPM 2.0, an empty disk), made
  # once by an administrator (README.md, "Windows template"): the Terraform token may clone
  # into its pool, not create a VM from nothing.
  clone {
    vm_id = var.windows_template_id
    full  = true
  }

  machine         = "q35"
  bios            = "ovmf"
  stop_on_destroy = true
  started         = true

  operating_system {
    type = "win11"
  }

  agent {
    enabled = false
  }

  cpu {
    cores = each.value.cores
    type  = "host"
  }

  memory {
    dedicated = each.value.memory
  }

  scsi_hardware = "virtio-scsi-single"

  disk {
    datastore_id = var.datastore
    interface    = "scsi0"
    size         = each.value.disk
    discard      = "on"
    ssd          = true
    iothread     = true
  }

  # No CD drive here: the installation, drivers and answer ISOs sit in an ISO storage the
  # Terraform token may not even list (it acts in var.pool only). The administrator's script
  # attaches them (ide0, ide1, ide2) and boots from the DVD; its "press any key" prompt then
  # times out to the disk on every later boot.
  boot_order = ["scsi0"]

  network_device {
    bridge      = var.bridge
    model       = "virtio"
    mac_address = each.value.mac
  }

  lifecycle {
    # The script attaches and later detaches the ISOs and sets the boot order: not a drift.
    ignore_changes = [cdrom, boot_order]
  }

  depends_on = [local_sensitive_file.autounattend, local_file.firstlogon]
}

output "windows_vms" {
  description = "Each Windows VM's id and address."
  value       = { for name, vm in proxmox_virtual_environment_vm.windows : name => { id = vm.vm_id, address = var.windows_vms[name].address } }
}

output "windows_admin_password" {
  description = "The local administrator's password, for the console only (SSH takes keys only): terraform output -json windows_admin_password."
  value       = { for name, p in random_password.windows_admin : name => p.result }
  sensitive   = true
}
