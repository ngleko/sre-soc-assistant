#!/usr/bin/env bash
# Start (or apply a lab/.env change to) the Wazuh single node, then make sure filebeat ships the
# archived events (every event, not only alerts) to wazuh-archives-*.
# The manager writes archives.json (logall_json in wazuh_manager.conf), but its image renders a
# filebeat.yml with the archives input disabled whenever the container is created: recreating
# the manager (a new LAB_AGENT_IP, an image upgrade) silently leaves the assistant with alerts
# only. Use this script instead of a bare docker compose up.
# Usage (on the lab host, from lab/):  scripts/start-wazuh.sh
set -euo pipefail
LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MANAGER=soc-wazuh-wazuh.manager-1
log() { printf '\033[1;34m[start-wazuh]\033[0m %s\n' "$*"; }

docker compose --env-file "${LAB_DIR}/.env" -f "${LAB_DIR}/wazuh/docker-compose.yml" up -d
for _ in $(seq 1 30); do docker exec "${MANAGER}" test -f /etc/filebeat/filebeat.yml && break; sleep 2; done
if docker exec "${MANAGER}" grep -A1 "archives:" /etc/filebeat/filebeat.yml | grep -q "enabled: false"; then
  log "Enabling filebeat archives (index wazuh-archives-*)"
  docker exec "${MANAGER}" sed -i '/archives:/{n;s/enabled: false/enabled: true/}' /etc/filebeat/filebeat.yml
  docker restart "${MANAGER}" >/dev/null
fi
docker exec "${MANAGER}" grep -A1 "archives:" /etc/filebeat/filebeat.yml | grep -q "enabled: true" \
  || { echo "filebeat archives are still disabled in ${MANAGER}" >&2; exit 1; }
log "Wazuh is up; archived events are shipped"
