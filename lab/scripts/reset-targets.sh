#!/usr/bin/env bash
# Give the lab targets a clean state (empty logs, no dropped files) without losing anything:
# the current runtime/ directory is archived under runtime.archive/<timestamp>/, then the
# targets are restarted on fresh directories. Containers are kept, so agents stay enrolled.
# Usage (on the VM, from lab/):  scripts/reset-targets.sh
set -euo pipefail
LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
COMPOSE=(docker compose -f "${LAB_DIR}/targets/docker-compose.yml")

"${COMPOSE[@]}" stop
if [ -d "${LAB_DIR}/runtime" ]; then
  mkdir -p "${LAB_DIR}/runtime.archive"
  ARCHIVE="${LAB_DIR}/runtime.archive/$(date -u +%Y%m%dT%H%M%SZ)"
  mv "${LAB_DIR}/runtime" "${ARCHIVE}"
  echo "Previous runtime archived to ${ARCHIVE#"${LAB_DIR}"/}"
fi
for host in srv-ssh-01 srv-web-01; do
  mkdir -p "${LAB_DIR}/runtime/${host}"/{logs/nginx,logs/squid,app,ssh}
  touch "${LAB_DIR}/runtime/${host}/logs/auth.log" "${LAB_DIR}/runtime/${host}/logs/nginx/access.log" \
        "${LAB_DIR}/runtime/${host}/logs/squid/access.log"
done
# Bind mounts are resolved at start time, so the restarted containers see the new directories.
"${COMPOSE[@]}" start
echo "Targets restarted on a clean state. Wait ~90 s for file-integrity baselines before replaying."
