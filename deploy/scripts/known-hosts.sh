#!/usr/bin/env bash
# Learn the SSH host keys of the VMs Terraform made, through the jump host that sits on their
# network, instead of trusting whatever answers the first connection (trust on first use).
# Run after `terraform apply`, before Ansible. A key that later differs is an alarm: find out
# why before removing it (ssh-keygen -R), never accept it blindly.
#
# Usage: deploy/scripts/known-hosts.sh INVENTORY JUMP_HOST [KNOWN_HOSTS]
#        deploy/scripts/known-hosts.sh --forget INVENTORY [KNOWN_HOSTS]
#          before `terraform destroy` (which deletes the inventory): the VMs' keys go with them.
set -euo pipefail
if [[ "${1:-}" = "--forget" ]]; then
  inventory="${2:?inventory written by Terraform}"
  known="${3:-${HOME}/.ssh/known_hosts_socassist}"
  for address in $(grep -oE 'ansible_host: [0-9a-fA-F:.]+' "${inventory}" | awk '{print $2}'); do
    ssh-keygen -q -f "${known}" -R "${address}" >/dev/null 2>&1 && echo "${address}: forgotten"
  done
  rm -f "${known}.old"
  exit 0
fi
inventory="${1:?inventory written by Terraform}"
jump="${2:?jump host (ssh alias or user@host)}"
known="${3:-${HOME}/.ssh/known_hosts_socassist}"
addresses="$(grep -oE 'ansible_host: [0-9a-fA-F:.]+' "${inventory}" | awk '{print $2}')"
[[ -n "${addresses}" ]] || { echo "no ansible_host in ${inventory}" >&2; exit 1; }
touch "${known}" && chmod 600 "${known}"
for address in ${addresses}; do
  if ssh-keygen -F "${address}" -f "${known}" >/dev/null; then
    echo "${address}: already known, kept"
    continue
  fi
  # ssh-keyscan runs ON the jump host: the scan never crosses a network an attacker could sit on
  # between this machine and the VMs' bridge.
  scanned="$(ssh "${jump}" "ssh-keyscan -T 10 -t ed25519 ${address} 2>/dev/null")"
  [[ -n "${scanned}" ]] || { echo "${address}: no answer (still booting?)" >&2; exit 1; }
  printf '%s\n' "${scanned}" >> "${known}"
  echo "${address}: $(printf '%s\n' "${scanned}" | ssh-keygen -lf - | awk '{print $2}')"
done
echo "known hosts: ${known} (point ansible at it: UserKnownHostsFile)"
