#!/usr/bin/env bash
# A war-room demo from zero, on this machine, from the recorded attacks (no Wazuh lab needed).
#
#   scripts/demo.sh [--reset] [INCIDENT]        (make demo, make demo RESET=1)
#
# 1. starts Mattermost and its bootstrap (team, channels, analysts, bot): make chat-up;
# 2. copies the bot token and the button key into .env if they are not there yet (never printed);
# 3. uses its own state folder, .data/demo (--reset empties it and the incident channel);
# 4. replays the recorded Wazuh data, opens the incident's thread (triage card, regulatory
#    clocks, first decision) and runs the callback server until Ctrl-C.
#
# The model is the one .env configures (SOCA_LLM_*); variables set on the command line win.
set -euo pipefail

cd "$(dirname "$0")/.."
RESET=0
if [[ "${1:-}" == "--reset" ]]; then RESET=1; shift; fi
INCIDENT="${1:-INC-a1672154}"   # SSH brute force, sudo, persistence, mining, exfiltration
FIXTURES="tests/fixtures/wazuh"
DEMO=".data/demo"
MM_ENV="lab/mattermost/.env"

say() { printf '\n\033[1m== %s\033[0m\n' "$*"; }

say "1/4 War room (Mattermost on http://localhost:8065)"
lab/mattermost/bootstrap.sh

copy_secret() {  # copy_secret <name in lab/mattermost/.env> <name in .env>
  local value
  touch .env && chmod 600 .env
  if grep -q "^$2=." .env; then return; fi
  value="$(grep "^$1=" "${MM_ENV}" | cut -d= -f2-)"
  [[ -n "${value}" ]] || { echo "missing $1 in ${MM_ENV}" >&2; exit 1; }
  printf '%s=%s\n' "$2" "${value}" >> .env
  echo "$2 added to .env"
}
say "2/4 Bot token and button key"
copy_secret MM_BOT_TOKEN SOCA_CHAT_TOKEN
copy_secret SOC_ACTION_KEY SOCA_CHAT_ACTION_KEY

say "3/4 Demo state (${DEMO})"
if [[ "${RESET}" == 1 ]]; then
  rm -rf -- "${DEMO:?}"
  docker exec soc-chat-mattermost-1 mmctl --local channel delete soc:soc-incidents --confirm \
    >/dev/null 2>&1 || true
  lab/mattermost/bootstrap.sh >/dev/null   # recreates the empty channel and its members
  echo "demo state and ~soc-incidents emptied"
fi
mkdir -p "${DEMO}"
[[ -e "${DEMO}/kb" || ! -d .data/kb ]] || ln -s ../kb "${DEMO}/kb"   # reuse the embedding cache
export SOCA_DATA_DIR="${DEMO}" SOCA_NIS2_ENTITY="${SOCA_NIS2_ENTITY:-true}"

say "4/4 ${INCIDENT}: thread, then the callback server (Ctrl-C to stop)"
uv run socassist chat post -i "${INCIDENT}" -f "${FIXTURES}"
cat <<EOF

Open the link above and sign in (passwords: grep MM_PASSWORD ${MM_ENV}):
  alice, bob   analysts      carol   lead (~soc-leads)
Approve, reject, modify or investigate each step; ask "@socassist <question>" in the thread;
carol decides the NIS2 / GDPR clocks. Afterwards:
  SOCA_DATA_DIR=${DEMO} uv run socassist report -i ${INCIDENT} -f ${FIXTURES} --post
EOF
exec uv run socassist chat serve -f "${FIXTURES}"
