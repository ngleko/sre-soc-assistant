#!/usr/bin/env bash
# Start the war room and give it what the assistant needs, idempotently:
#   team "soc"; public channel ~soc-incidents (one thread per incident); private channel
#   ~soc-leads (its members are the leads who may give the second approval of a two-person
#   action); a system admin, three analysts (alice, bob, carol: carol is a lead) and the bot
#   "socassist" with an access token.
# Generated passwords, the bot token and the key that signs the bot's buttons (SOC_ACTION_KEY)
# go to lab/mattermost/.env (mode 600), never printed.
# Usage (from the repository):  lab/mattermost/bootstrap.sh
set -euo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENV_FILE="${DIR}/.env"
COMPOSE=(docker compose --env-file "${ENV_FILE}" -f "${DIR}/docker-compose.yml")
CONTAINER=soc-chat-mattermost-1

secret() { python3 -c 'import secrets; print("Mm-" + secrets.token_urlsafe(18) + "-7a")'; }
set_env() {  # name value: write or replace one line of the .env
  grep -v "^$1=" "${ENV_FILE}" >"${ENV_FILE}.tmp" || true
  printf '%s=%s\n' "$1" "$2" >>"${ENV_FILE}.tmp"
  mv "${ENV_FILE}.tmp" "${ENV_FILE}"
  chmod 600 "${ENV_FILE}"
}
get_env() { grep "^$1=" "${ENV_FILE}" 2>/dev/null | cut -d= -f2- || true; }

touch "${ENV_FILE}"
chmod 600 "${ENV_FILE}"
for name in MM_DB_PASSWORD MM_PASSWORD_ADMIN MM_PASSWORD_ALICE MM_PASSWORD_BOB MM_PASSWORD_CAROL \
  SOC_ACTION_KEY; do
  [[ -n "$(get_env "${name}")" ]] || set_env "${name}" "$(secret)"
done

"${COMPOSE[@]}" up -d
echo -n "Waiting for Mattermost"
until docker exec "${CONTAINER}" mmctl --local system status >/dev/null 2>&1; do
  echo -n .
  sleep 3
done
echo " up"
mm() { docker exec "${CONTAINER}" mmctl --local "$@"; }
quiet() { "$@" >/dev/null 2>&1 || true; }  # "already exists" is fine: the script is re-runnable

quiet mm team create --name soc --display-name "SOC" --private
quiet mm channel create --team soc --name soc-incidents --display-name "SOC incidents"
quiet mm channel create --team soc --name soc-leads --display-name "SOC leads" --private

quiet mm user create --username admin --email admin@soc.example \
  --password "$(get_env MM_PASSWORD_ADMIN)" --system-admin
for who in alice bob carol; do
  upper="$(echo "${who}" | tr '[:lower:]' '[:upper:]')"
  quiet mm user create --username "${who}" --email "${who}@soc.example" \
    --password "$(get_env "MM_PASSWORD_${upper}")"
done
quiet mm team users add soc admin alice bob carol
quiet mm channel users add soc:soc-incidents admin alice bob carol
quiet mm channel users add soc:soc-leads carol

# Bots cannot be created in local mode: use the REST API with a short admin session.
API=http://127.0.0.1:8065/api/v4
session="$(curl -sf -i -X POST "${API}/users/login" -H 'Content-Type: application/json' \
  -d "{\"login_id\":\"admin\",\"password\":\"$(get_env MM_PASSWORD_ADMIN)\"}" |
  tr -d '\r' | sed -n 's/^[Tt]oken: //p')"
[[ -n "${session}" ]] || { echo "Could not sign in as admin" >&2; exit 1; }
api() { curl -sf -H "Authorization: Bearer ${session}" -H 'Content-Type: application/json' "$@"; }
field() { python3 -c "import json,sys; print(json.load(sys.stdin).get('$1', ''))"; }
bot_id="$(api "${API}/users/username/socassist" 2>/dev/null | field id 2>/dev/null || true)"
if [[ -z "${bot_id}" ]]; then
  bot_id="$(api -X POST "${API}/bots" -d '{"username":"socassist","display_name":"SOC assistant",
    "description":"Triage, proposed actions and approvals for each incident"}' | field user_id)"
fi
quiet mm team users add soc socassist
quiet mm channel users add soc:soc-incidents socassist
quiet mm channel users add soc:soc-leads socassist   # to read who the leads are
if [[ -z "$(get_env MM_BOT_TOKEN)" ]]; then
  token="$(api -X POST "${API}/users/${bot_id}/tokens" -d '{"description":"assistant"}' | field token)"
  [[ -n "${token}" ]] || { echo "Could not create the bot token" >&2; exit 1; }
  set_env MM_BOT_TOKEN "${token}"
fi
api -X POST "${API}/users/logout" >/dev/null || true
echo "War room ready on http://localhost:8065 (team soc, ~soc-incidents, ~soc-leads)."
echo "Passwords and the bot token are in lab/mattermost/.env (mode 600)."
