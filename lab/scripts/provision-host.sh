#!/usr/bin/env bash
# Prepare a fresh Ubuntu 24.04 VM to host the lab: Docker, kernel settings, swap, Ollama models.
# Idempotent: safe to re-run. Run it once as a sudo-capable user, then log out and back in
# (docker group), then run scripts/bootstrap.sh.
# Usage (on the VM, from the repository's lab/ directory):  scripts/provision-host.sh
#
# Assumes Ollama is already installed as a systemd service (https://ollama.com/download).
# The host firewall (ufw: deny incoming, allow 22/443/11434 on the VPN interfaces only) is
# managed by the VM's owner and is not changed here.
set -euo pipefail

LLM_MODEL="${SOCA_LLM_MODEL:-qwen3:30b-a3b}"
EMBED_MODEL="${SOCA_EMBED_MODEL:-bge-m3}"
SWAP_SIZE="${LAB_SWAP_SIZE:-4G}"
log() { printf '\033[1;34m[provision]\033[0m %s\n' "$*"; }

# --- 1. Docker Engine + Compose plugin (Docker's own apt repository) ---------------------
if ! command -v docker >/dev/null; then
  log "Installing Docker Engine and the Compose plugin"
  sudo apt-get update -q
  sudo apt-get install -y -q ca-certificates curl
  sudo install -m 0755 -d /etc/apt/keyrings
  sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
  sudo chmod a+r /etc/apt/keyrings/docker.asc
  # shellcheck source=/dev/null
  codename="$(. /etc/os-release && echo "${VERSION_CODENAME}")"
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu ${codename} stable" \
    | sudo tee /etc/apt/sources.list.d/docker.list >/dev/null
  sudo apt-get update -q
  sudo apt-get install -y -q docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
fi
if ! id -nG "${USER}" | grep -qw docker; then
  log "Adding ${USER} to the docker group (log out and back in to use it)"
  sudo usermod -aG docker "${USER}"
fi

# --- 2. Kernel settings ----------------------------------------------------------------------
# * vm.max_map_count: OpenSearch (the Wazuh indexer) refuses to start below 262144.
# * vm.swappiness=10: keep the model and the indexer in RAM, swap only under real pressure.
# * net.ipv4.ip_nonlocal_bind=1: lets Docker publish the dashboard on the VPN addresses even
#   when the VPN interface comes up after Docker at boot (otherwise the container fails to start).
log "Applying kernel settings (/etc/sysctl.d/90-soc-lab.conf)"
sudo tee /etc/sysctl.d/90-soc-lab.conf >/dev/null <<'SYSCTL'
# SOC lab (sre-soc-assistant): see lab/scripts/provision-host.sh
vm.max_map_count=1048576
vm.swappiness=10
net.ipv4.ip_nonlocal_bind=1
SYSCTL
sudo sysctl -q --system

# --- 3. Swap: a safety net, not working memory --------------------------------------------
if [[ -z "$(swapon --noheadings)" ]]; then
  log "Creating a ${SWAP_SIZE} swap file"
  sudo fallocate -l "${SWAP_SIZE}" /swapfile
  sudo chmod 600 /swapfile
  sudo mkswap /swapfile >/dev/null
  sudo swapon /swapfile
  grep -q '^/swapfile ' /etc/fstab || echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab >/dev/null
fi

# --- 4. Ollama: keep the chat model and the embedding model loaded together ---------------
# Triage alternates retrieval (embeddings) and generation: with a single loaded model Ollama
# would unload the 19 GB chat model on every search. A separate drop-in leaves the owner's
# own settings untouched (later drop-ins win).
command -v ollama >/dev/null || { echo "Ollama is required: https://ollama.com/download" >&2; exit 1; }
DROPIN=/etc/systemd/system/ollama.service.d/zz-soc-assistant.conf
if [[ ! -f "${DROPIN}" ]]; then
  log "Allowing Ollama to keep two models loaded (${DROPIN})"
  sudo mkdir -p "$(dirname "${DROPIN}")"
  sudo tee "${DROPIN}" >/dev/null <<'UNIT'
# sre-soc-assistant: chat model + embedding model resident together
[Service]
Environment="OLLAMA_MAX_LOADED_MODELS=2"
UNIT
  sudo systemctl daemon-reload
  sudo systemctl restart ollama
  sleep 3
fi
for model in "${LLM_MODEL}" "${EMBED_MODEL}"; do
  if ! ollama list | awk 'NR > 1 {print $1}' | grep -qx "${model}\(:latest\)\?"; then
    log "Pulling ${model}"
    ollama pull "${model}"
  fi
done

log "Done. Docker $(docker --version | awk '{print $3}' | tr -d ,), models: $(ollama list | awk 'NR > 1 {printf "%s ", $1}')"
log "Next: log out and back in if you were just added to the docker group, then scripts/bootstrap.sh"
