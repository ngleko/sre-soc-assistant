#!/usr/bin/env bash
# Create the targets' runtime directories (bind-mounted into the containers) and plant the
# honeytokens. Idempotent; used by bootstrap.sh and reset-targets.sh.
#
# Honeytoken: a decoy credentials file in the web application's config directory. The account
# it names (svc-backup) exists nowhere, so any use of it is a reliable sign that someone read the
# file (custom Wazuh rule 100100, behavioural rule "honeytoken" in the assistant).
set -euo pipefail
LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

for host in srv-ssh-01 srv-web-01; do
  root="${LAB_DIR}/runtime/${host}"
  mkdir -p "${root}"/{logs/nginx,logs/squid,app/config,ssh}
  touch "${root}/logs/auth.log" "${root}/logs/nginx/access.log" "${root}/logs/squid/access.log"
done

decoy="${LAB_DIR}/runtime/srv-web-01/app/config/.backup.env"
if [[ ! -f "${decoy}" ]]; then
  cat > "${decoy}" <<'DECOY'
# LAB-HONEYTOKEN: decoy, the account below exists on no host and the value is not a secret.
BACKUP_SSH_HOST=srv-ssh-01
BACKUP_SSH_USER=svc-backup
BACKUP_SSH_PASS=decoy-value-not-a-secret
DECOY
fi
