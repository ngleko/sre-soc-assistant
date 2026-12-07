#!/usr/bin/env bash
# Check the lab's custom Wazuh rules: every line of wazuh/rules-tests.tsv goes through the real
# decoders and rules (wazuh-logtest) and must fire the expected rule id ("none": no alert).
# Usage (on the VM, from lab/):  scripts/test-rules.sh
set -euo pipefail
LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MANAGER=soc-wazuh-wazuh.manager-1
pass=0
fail=0
while IFS=$'\t' read -r expected line; do
  [[ -z "${expected}" || "${expected}" == \#* ]] && continue
  output="$(printf '%s\n' "${line}" | docker exec -i "${MANAGER}" /var/ossec/bin/wazuh-logtest 2>&1)"
  if grep -q "Alert to be generated" <<<"${output}"; then
    got="$(grep -oP "^\s*id: '\K[0-9]+" <<<"${output}" | tail -1)"
  else
    got=none
  fi
  if [[ "${got}" == "${expected}" ]]; then
    pass=$((pass + 1))
    printf 'ok    %-6s %s\n' "${got}" "${line:0:90}"
  else
    fail=$((fail + 1))
    printf 'FAIL  expected %s, got %s: %s\n' "${expected}" "${got}" "${line:0:90}"
  fi
done < "${LAB_DIR}/wazuh/rules-tests.tsv"
echo "${pass} passed, ${fail} failed"
[[ "${fail}" -eq 0 ]]
