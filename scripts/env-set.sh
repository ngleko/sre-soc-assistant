#!/usr/bin/env bash
# Set KEY in .env (created mode 600 if missing) to the value read on stdin, without printing it.
# Usage: <command printing the value> | scripts/env-set.sh KEY [file]
set -euo pipefail
key="${1:?usage: env-set.sh KEY [file]}"
file="${2:-.env}"
IFS= read -r value || true
[[ -n "${value}" ]] || { echo "env-set: no value for ${key} on stdin" >&2; exit 1; }
touch "${file}"
chmod 600 "${file}"
{ grep -v "^${key}=" "${file}" || true; printf '%s=%s\n' "${key}" "${value}"; } >"${file}.tmp"
mv "${file}.tmp" "${file}"
chmod 600 "${file}"
echo "${key} set in ${file}"
