#!/usr/bin/env bash
# Rebuild the lab targets on the agent image of targets/agent/ (soc-response and its tools) and
# recreate them with NET_ADMIN, keeping each agent's enrolment key (and so its agent id).
# Run once after pulling a change to targets/agent/; later recreations reuse lab/agent-keys/.
# Usage (on the VM, from lab/):  scripts/upgrade-targets.sh
set -euo pipefail
LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
COMPOSE=(docker compose -f "${LAB_DIR}/targets/docker-compose.yml")

for host in srv-ssh-01 srv-web-01; do
  keys="${LAB_DIR}/agent-keys/${host}/client.keys"
  if [[ ! -s "${keys}" ]]; then
    mkdir -p "$(dirname "${keys}")"
    docker cp "soc-targets-${host}-1:/var/ossec/etc/client.keys" "${keys}"
    chmod 600 "${keys}"
    echo "Saved ${host}'s enrolment key to ${keys#"${LAB_DIR}"/}"
  fi
  # Later runs: the key already belongs to the container's wazuh user (set below), so it is
  # left as it is (a chmod here would fail, and stop the script before the rebuild).
done
# The key file is read by the agent's wazuh user inside the container (uid of the image).
uid="$(docker run --rm --entrypoint id wazuh/wazuh-agent:4.14.11 -u wazuh)"
gid="$(docker run --rm --entrypoint id wazuh/wazuh-agent:4.14.11 -g wazuh)"
sudo chown "${uid}:${gid}" "${LAB_DIR}"/agent-keys/*/client.keys
sudo chmod 640 "${LAB_DIR}"/agent-keys/*/client.keys

"${COMPOSE[@]}" build
"${COMPOSE[@]}" up -d --force-recreate
echo "Targets recreated. Check: docker exec soc-targets-srv-web-01-1 iptables -S"
