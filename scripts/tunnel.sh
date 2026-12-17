#!/usr/bin/env bash
# Forward a remote server's Ollama port to localhost, over SSH (never expose Ollama publicly).
# Not needed when the server is on this machine or reachable on your network (VPN, LAN): set
# SOCA_OLLAMA_HOST=http://<host>:11434 instead.
# Usage: scripts/tunnel.sh [user@host]   (default: $SOCA_VM_SSH)
set -euo pipefail
HOST="${1:-${SOCA_VM_SSH:-}}"
[[ -n "${HOST}" ]] || { echo "usage: $0 user@host (or set SOCA_VM_SSH)" >&2; exit 2; }
PORT="${SOCA_OLLAMA_PORT:-11434}"
if grep -q ":${PORT} " <<<"$(ss -ltn 2>/dev/null)"; then
  echo "Port ${PORT} already listening locally - tunnel probably open."
  exit 0
fi
ssh -f -N -o ExitOnForwardFailure=yes -L "${PORT}:localhost:11434" "${HOST}"
echo "Tunnel up: http://localhost:${PORT} -> ${HOST}:11434"
