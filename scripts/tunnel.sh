#!/usr/bin/env bash
# Forward the VM's Ollama port to localhost (Ollama must never be exposed publicly).
# Optional when the laptop is on the VM's VPN (NetBird): set
# SOCA_OLLAMA_HOST=http://lab-sre-llm.netbird.selfhosted:11434 instead.
# Usage: scripts/tunnel.sh [user@host]   (default: $SOCA_VM_SSH, else leonce@lab-sre-llm.netbird.selfhosted)
set -euo pipefail
HOST="${1:-${SOCA_VM_SSH:-leonce@lab-sre-llm.netbird.selfhosted}}"
PORT="${SOCA_OLLAMA_PORT:-11434}"
if ss -ltn 2>/dev/null | grep -q ":${PORT} "; then
  echo "Port ${PORT} already listening locally - tunnel probably open."
  exit 0
fi
ssh -f -N -o ExitOnForwardFailure=yes -L "${PORT}:localhost:11434" "${HOST}"
echo "Tunnel up: http://localhost:${PORT} -> ${HOST}:11434"
