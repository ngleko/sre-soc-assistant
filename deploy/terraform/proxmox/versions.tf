terraform {
  required_version = ">= 1.6"
  required_providers {
    # The maintained Proxmox VE provider. Pinned; .terraform.lock.hcl records its checksums.
    proxmox = {
      source  = "bpg/proxmox"
      version = "= 0.127.0"
    }
    local = {
      source  = "hashicorp/local"
      version = "= 2.9.1"
    }
    random = {
      source  = "hashicorp/random"
      version = "= 3.8.1"
    }
  }
}

provider "proxmox" {
  # The endpoint and the API token come from the environment, never from a file in git:
  #   PROXMOX_VE_ENDPOINT=https://<proxmox>:8006/
  #   PROXMOX_VE_API_TOKEN='terraform@pve!socassist=<secret>'
  # The token's account may manage VMs in var.pool only (README.md, "Least privilege").
  insecure = var.insecure_tls
}
