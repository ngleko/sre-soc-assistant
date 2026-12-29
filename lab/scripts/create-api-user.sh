#!/usr/bin/env bash
# Create (or rotate the password of) the Wazuh API account of the SOC assistant's executor, with
# the least it needs: run active responses on, and read, the agents it may act on. Nothing else:
# not the manager, no rules, no users, no other agent. The admin account (wazuh-wui) is used
# only to run this script.
# The agents are given as ids (default: the lab's 001 and 002). Running it again with another
# list replaces the scope. Leave out the agents that must never be acted on (the SIEM, a VPN
# server, the analysts' machines): the executor cannot reach them, whatever is approved.
# The new password is written to lab/.env as WAZUH_SOC_API_PASSWORD (mode 600), never printed.
# Usage (on the manager host, from lab/):  scripts/create-api-user.sh [AGENT_ID ...]
set -euo pipefail
LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="${LAB_DIR}/.env"
API=https://127.0.0.1:55000
USER_NAME=soc-assistant
AGENTS=("$@")
[[ ${#AGENTS[@]} -gt 0 ]] || AGENTS=(001 002)
for id in "${AGENTS[@]}"; do
  [[ "${id}" =~ ^[0-9]{3,}$ && "${id}" != 000 ]] || { echo "not an agent id: ${id} (never 000)" >&2; exit 1; }
done

admin_password="$(grep '^WAZUH_API_PASSWORD=' "${ENV_FILE}" | cut -d= -f2-)"
token="$(curl -sfk -u "wazuh-wui:${admin_password}" -X POST \
  "${API}/security/user/authenticate?raw=true")"
api() {  # method path [json]
  curl -sfk -X "$1" -H "Authorization: Bearer ${token}" -H 'Content-Type: application/json' \
    "${API}$2" ${3:+-d "$3"}
}
first_id() {  # the id of the first affected item, or nothing
  python3 -c 'import json,sys; i=json.load(sys.stdin)["data"]["affected_items"]; print(i[0]["id"] if i else "")'
}
# Upper, lower, digit and symbol: the API's password policy.
password="Soc-$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')-9a"

resources="$(printf '"agent:id:%s",' "${AGENTS[@]}")"
resources="[${resources%,}]"
policy_ids=()
for spec in "soc_assistant_active_response:active-response:command" "soc_assistant_read:agent:read"; do
  name="${spec%%:*}"
  action="${spec#*:}"
  id="$(api GET "/security/policies?search=${name}" | first_id)"
  body="{\"name\":\"${name}\",\"policy\":{\"actions\":[\"${action}\"],\"resources\":${resources},\"effect\":\"allow\"}}"
  if [[ -z "${id}" ]]; then
    id="$(api POST /security/policies "${body}" | first_id)"
  else
    api PUT "/security/policies/${id}" "${body}" >/dev/null
  fi
  policy_ids+=("${id}")
done

role_id="$(api GET "/security/roles?search=soc_assistant" | first_id)"
[[ -n "${role_id}" ]] || role_id="$(api POST /security/roles '{"name":"soc_assistant"}' | first_id)"
api POST "/security/roles/${role_id}/policies?policy_ids=$(IFS=,; echo "${policy_ids[*]}")" >/dev/null || true

user_id="$(api GET "/security/users?search=${USER_NAME}" | first_id)"
if [[ -z "${user_id}" ]]; then
  user_id="$(api POST /security/users "{\"username\":\"${USER_NAME}\",\"password\":\"${password}\"}" | first_id)"
else
  api PUT "/security/users/${user_id}" "{\"password\":\"${password}\"}" >/dev/null
fi
api POST "/security/users/${user_id}/roles?role_ids=${role_id}" >/dev/null || true

touch "${ENV_FILE}"
chmod 600 "${ENV_FILE}"
grep -v '^WAZUH_SOC_API_PASSWORD=' "${ENV_FILE}" >"${ENV_FILE}.tmp" || true
printf 'WAZUH_SOC_API_PASSWORD=%s\n' "${password}" >>"${ENV_FILE}.tmp"
mv "${ENV_FILE}.tmp" "${ENV_FILE}"
chmod 600 "${ENV_FILE}"
echo "API user ${USER_NAME} ready (role soc_assistant: active-response:command and agent:read on" \
  "agents ${AGENTS[*]}); password saved to lab/.env as WAZUH_SOC_API_PASSWORD"
