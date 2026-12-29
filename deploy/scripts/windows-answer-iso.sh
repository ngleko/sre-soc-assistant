#!/usr/bin/env bash
# The answer ISO of a Windows test VM (deploy/terraform/proxmox/windows.tf), on the Proxmox host.
#
#   windows-answer-iso.sh upload NAME   build NAME-answer.iso from Terraform's files, upload it,
#                                       attach it, Windows' and the VirtIO drivers' ISOs to the VM
#   windows-answer-iso.sh boot   NAME   power the VM off and on (IDE drives attach only then) and
#                                       press Enter at "Press any key to boot from CD"
#   windows-answer-iso.sh remove NAME   once Windows is installed: detach the three ISOs
#                                       and delete the answer ISO, which holds a password
#
# Talks to the Proxmox host as an administrator over SSH (PROXMOX_SSH, default "proxmox"): ISO
# storage and keystrokes are outside what the Terraform token may do, on purpose.
set -euo pipefail

usage() { sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
[[ $# -eq 2 ]] || usage
action=$1 name=$2
case $name in *[!A-Za-z0-9-]* | "") echo "bad VM name: $name" >&2; exit 2 ;; esac

here=$(cd "$(dirname "$0")" && pwd)
src=${WINDOWS_ANSWER_DIR:-$here/../ansible/artifacts/proxmox/windows}/$name
host=${PROXMOX_SSH:-proxmox}
iso_dir=${PROXMOX_ISO_DIR:-/var/lib/vz/template/iso}
iso=$name-answer.iso
# Both already in the ISO storage, Windows' checked against Microsoft's published SHA-256.
windows=${WINDOWS_ISO:-local:iso/win11-ent-eval.iso}
virtio=${VIRTIO_ISO:-local:iso/virtio-win.iso}

vmid() {
  # The VM id from its name, on the host itself (never guessed).
  ssh "$host" "qm list" | awk -v n="$name" '$2 == n { print $1 }'
}

case $action in
upload)
  for f in autounattend.xml firstlogon.ps1; do
    [[ -s "$src/$f" ]] || { echo "missing $src/$f: run terraform apply -target=local_sensitive_file.autounattend -target=local_file.firstlogon first" >&2; exit 1; }
  done
  work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
  xorriso -as mkisofs -quiet -J -r -V ANSWER -o "$work/$iso" \
    "$src/autounattend.xml" "$src/firstlogon.ps1"
  chmod 600 "$work/$iso"
  # Root-only on the host; written under a temporary name, then moved, so Proxmox never sees half.
  scp -q "$work/$iso" "$host:$iso_dir/.$iso.part"
  ssh "$host" "chmod 600 '$iso_dir/.$iso.part' && mv '$iso_dir/.$iso.part' '$iso_dir/$iso'"
  id=$(vmid); [[ -n "$id" ]] || { echo "no VM named $name: terraform apply first" >&2; exit 1; }
  ssh "$host" "qm set $id --ide0 '$windows,media=cdrom' --ide1 '$virtio,media=cdrom' --ide2 'local:iso/$iso,media=cdrom' --boot 'order=ide0;scsi0' >/dev/null"
  echo "uploaded $iso_dir/$iso; VM $id has $windows, $virtio and it attached"
  ;;
boot)
  id=$(vmid); [[ -n "$id" ]] || { echo "no VM named $name" >&2; exit 1; }
  # A CD drive cannot be hot-plugged: the VM must stop for the attached ISOs to appear. Then
  # the firmware's prompt lasts about 5 s: press Enter for 6 s from the start, no longer:
  # Setup's first screen has Cancel focused.
  ssh "$host" "qm stop $id && qm start $id && for i in \$(seq 12); do sleep 0.5; qm sendkey $id ret; done"
  echo "VM $id booting from the installation DVD; watch it on the Proxmox console"
  ;;
remove)
  id=$(vmid); [[ -n "$id" ]] || { echo "no VM named $name" >&2; exit 1; }
  ssh "$host" "qm set $id --delete ide0,ide1,ide2 --boot order=scsi0 >/dev/null"
  ssh "$host" "shred -u '$iso_dir/$iso' 2>/dev/null || rm -f '$iso_dir/$iso'"
  echo "VM $id: installation media detached, $iso deleted"
  ;;
*) usage ;;
esac
