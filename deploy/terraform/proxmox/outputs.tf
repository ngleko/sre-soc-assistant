output "vms" {
  description = "Each VM's id and address."
  value       = { for name, vm in proxmox_virtual_environment_vm.vm : name => { id = vm.vm_id, address = var.vms[name].address } }
}

output "inventory" {
  description = "The Ansible inventory written for these VMs."
  value       = local_file.inventory.filename
}
