#!/usr/bin/env bash
# Forward the VM's Ollama port to localhost (Ollama must never be exposed publicly).
# Usage: scripts/tunnel.sh [ssh-host]   (default: vm-openstack, from ~/.ssh/config)
set -euo pipefail
HOST="${1:-${SOCA_VM_HOST:-vm-openstack}}"
PORT="${SOCA_OLLAMA_PORT:-11434}"
if ss -ltn 2>/dev/null | grep -q ":${PORT} "; then
  echo "Port ${PORT} already listening locally - tunnel probably open."
  exit 0
fi
ssh -f -N -o ExitOnForwardFailure=yes -L "${PORT}:localhost:11434" "ubuntu@${HOST}"
echo "Tunnel up: http://localhost:${PORT} -> ${HOST}:11434"
