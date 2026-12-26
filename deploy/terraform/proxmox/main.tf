# Test or lab VMs on Proxmox VE, cloned from a cloud-init template; Ansible configures them.
# Nothing here opens a service: the VMs get an admin account reachable by key only, and the
# Ansible playbooks (deploy/ansible) install and harden Wazuh, the agents and socassist.

resource "proxmox_virtual_environment_vm" "vm" {
  for_each = var.vms

  name        = each.key
  vm_id       = each.value.id
  node_name   = var.node
  pool_id     = var.pool
  description = "socassist ${each.value.role} (Terraform: deploy/terraform/proxmox)"
  tags        = ["socassist", each.value.role]

  clone {
    vm_id = var.template_id
    full  = true
  }

  machine         = "q35"
  bios            = "ovmf"
  stop_on_destroy = true

  agent {
    enabled = false # the cloud image has no guest agent; addresses are static
  }

  cpu {
    cores = each.value.cores
    type  = "host"
  }

  memory {
    dedicated = each.value.memory
  }

  disk {
    datastore_id = var.datastore
    interface    = "scsi0"
    size         = each.value.disk
    discard      = "on"
    ssd          = true
  }

  network_device {
    bridge = var.bridge
  }

  initialization {
    datastore_id = var.datastore
    ip_config {
      ipv4 {
        address = "${each.value.address}/${var.network.prefix}"
        gateway = var.network.gateway
      }
    }
    dns {
      servers = var.network.dns
    }
    user_account {
      username = var.admin_user
      keys     = var.ssh_public_keys
    }
  }

  lifecycle {
    # cloud-init runs once. Changing its data later gives the VM a new instance id, and cloud-init
    # then regenerates the SSH host keys: a "host key changed" that must stay an alarm, never a
    # routine. Later changes (DNS, keys) go through Ansible.
    ignore_changes = [initialization]
  }
}

resource "local_file" "inventory" {
  filename        = var.inventory_path
  file_permission = "0600"
  content = templatefile("${path.module}/inventory.yml.tftpl", {
    admin_user = var.admin_user
    ssh_jump   = var.ssh_jump
    groups = {
      for role in ["wazuh", "socassist", "agents"] :
      role => { for name, vm in var.vms : name => vm.address if vm.role == role }
    }
    # Not in `agents`: those playbooks are for Linux. Their agent comes from the fleet tool
    # (deploy/windows); the Wazuh node's firewall lets them in all the same.
    windows = { for name, vm in var.windows_vms : name => vm.address }
  })
}
