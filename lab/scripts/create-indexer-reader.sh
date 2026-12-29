#!/usr/bin/env bash
# Create (or rotate the password of) the indexer account the SOC assistant reads with: read-only,
# on the two Wazuh event indices only (wazuh-alerts-*, wazuh-archives-*). It cannot write,
# delete, change settings or read any other index (security configuration, agents' states...).
# The admin account is used only to run this script.
# The password is written to lab/.env as WAZUH_SOC_INDEXER_PASSWORD (mode 600), never printed,
# and no password is passed on a command line (other users could read it with ps).
#
# The account lives in the indexer's security index, so it survives restarts and upgrades.
# Running securityadmin.sh by hand (as the Wazuh password-change procedure does) rewrites that
# index from the files: run this script again afterwards.
# Usage (on the lab host, from lab/):  scripts/create-indexer-reader.sh
set -euo pipefail
LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="${LAB_DIR}/.env"
INDEXER=https://127.0.0.1:9200  # loopback published port: the certificate names wazuh.indexer
USER_NAME=socassist-reader
ROLE=socassist_reader

admin_password="$(sed -n 's/^WAZUH_INDEXER_PASSWORD=//p' "${ENV_FILE}")"
[[ -n "${admin_password}" ]] || { echo "WAZUH_INDEXER_PASSWORD missing from ${ENV_FILE}" >&2; exit 1; }
api() {  # method path [json on stdin]: credentials through a curl config on a file descriptor
  curl -sS -f -k -X "$1" -H 'Content-Type: application/json' \
    -K <(printf 'user = "admin:%s"\n' "${admin_password}") "${INDEXER}$2" ${3:+--data-binary @-}
}
password="$(python3 -c 'import secrets; print("Rd-" + secrets.token_urlsafe(24) + "-7a")')"

api PUT "/_plugins/_security/api/roles/${ROLE}" body >/dev/null <<'JSON'
{"description": "SOC assistant: read Wazuh events, nothing else",
 "cluster_permissions": [],
 "index_permissions": [{"index_patterns": ["wazuh-alerts-*", "wazuh-archives-*"],
                        "allowed_actions": ["read"]}]}
JSON
python3 -c 'import json,sys; print(json.dumps({"password": sys.stdin.read().strip(),
  "description": "SOC assistant (read-only)"}))' <<<"${password}" \
  | api PUT "/_plugins/_security/api/internalusers/${USER_NAME}" body >/dev/null
api PUT "/_plugins/_security/api/rolesmapping/${ROLE}" body >/dev/null <<JSON
{"users": ["${USER_NAME}"]}
JSON

touch "${ENV_FILE}"
chmod 600 "${ENV_FILE}"
grep -v '^WAZUH_SOC_INDEXER_PASSWORD=' "${ENV_FILE}" >"${ENV_FILE}.tmp" || true
printf 'WAZUH_SOC_INDEXER_PASSWORD=%s\n' "${password}" >>"${ENV_FILE}.tmp"
mv "${ENV_FILE}.tmp" "${ENV_FILE}"
chmod 600 "${ENV_FILE}"
echo "Indexer user ${USER_NAME} ready (role ${ROLE}: read on wazuh-alerts-* and wazuh-archives-*" \
  "only); password saved to lab/.env as WAZUH_SOC_INDEXER_PASSWORD"
