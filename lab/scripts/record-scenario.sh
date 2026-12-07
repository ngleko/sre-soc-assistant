#!/usr/bin/env bash
# Replay a scenario and record, as JSON lines, every alert Wazuh raised and every event it
# archived (including events no rule matched).
# The recording is an offline fixture: tests of the ingestion/correlation code use it
# without needing the VM.
# Usage (on the VM, from lab/):  scripts/record-scenario.sh <scenario-id> [settle-seconds=60]
set -euo pipefail
LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCENARIO="${1:?usage: record-scenario.sh <scenario-id> [settle-seconds]}"
SETTLE="${2:-60}"
OUT_DIR="${LAB_DIR}/recordings"
mkdir -p "${OUT_DIR}"

START="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
"${LAB_DIR}/replay/replay.py" "${SCENARIO}"
echo "Waiting ${SETTLE}s for agent -> manager -> indexer..."
sleep "${SETTLE}"
END="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

ALERTS="${OUT_DIR}/${SCENARIO}.alerts.jsonl"
EVENTS="${OUT_DIR}/${SCENARIO}.events.jsonl"
"${LAB_DIR}/scripts/recent-alerts.py" --since "${START}" --until "${END}" --json > "${ALERTS}"
"${LAB_DIR}/scripts/recent-alerts.py" --since "${START}" --until "${END}" --json --events > "${EVENTS}"
echo "Recorded ${SCENARIO}: $(wc -l < "${ALERTS}") alert(s), $(wc -l < "${EVENTS}") event(s) (window ${START} .. ${END})"
