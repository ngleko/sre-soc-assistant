#!/usr/bin/env bash
# Push wazuh/config/wazuh_cluster/{local_rules.xml,wazuh_manager.conf} into the running manager and
# reload it, then run the rule tests. Needed because the /wazuh-config-mount copy only happens when
# the container is *created*: a plain restart keeps the old files (and recreating it resets
# filebeat's archives).
# Usage (on the VM, from lab/):  scripts/reload-rules.sh
set -euo pipefail
LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MANAGER=soc-wazuh-wazuh.manager-1
RULES=/var/ossec/etc/rules/local_rules.xml
CONF=/var/ossec/etc/ossec.conf

docker cp "${LAB_DIR}/wazuh/config/wazuh_cluster/local_rules.xml" "${MANAGER}:${RULES}"
docker exec "${MANAGER}" chown wazuh:wazuh "${RULES}"
docker exec "${MANAGER}" chmod 660 "${RULES}"
docker cp "${LAB_DIR}/wazuh/config/wazuh_cluster/wazuh_manager.conf" "${MANAGER}:${CONF}"
docker exec "${MANAGER}" chown root:wazuh "${CONF}"
docker exec "${MANAGER}" chmod 660 "${CONF}"
# wazuh-analysisd -t validates the whole ruleset before anything is restarted.
docker exec "${MANAGER}" /var/ossec/bin/wazuh-analysisd -t
docker exec "${MANAGER}" /var/ossec/bin/wazuh-control restart >/dev/null
echo "Rules reloaded: $(docker exec "${MANAGER}" grep -c '<rule id=' "${RULES}") custom rule(s)"
"${LAB_DIR}/scripts/test-rules.sh"
