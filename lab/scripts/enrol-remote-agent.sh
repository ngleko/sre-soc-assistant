#!/usr/bin/env bash
# Register a remote Wazuh agent on the manager and print its key line, without opening the
# enrolment port (1515): the key travels over SSH, from the manager host to the agent host.
# Running it again for a known name prints the same key; it never creates a second agent.
# The key is the agent's only secret: it goes to stdout only, so pipe it, never paste it.
# The new agent is observed only: the executor cannot act on it until its id is added to
# scripts/create-api-user.sh, which it should not be for a critical host (VPN server, SIEM).
#
# Usage (from your machine; LAB = the manager host, REMOTE = the agent host):
#   ssh LAB 'cd sre-soc-assistant/lab && scripts/enrol-remote-agent.sh NAME' \
#     | ssh REMOTE 'sudo install -m 640 -o root -g wazuh /dev/stdin /var/ossec/etc/client.keys \
#                   && sudo systemctl restart wazuh-agent'
set -euo pipefail
MANAGER=soc-wazuh-wazuh.manager-1
KEYS=/var/ossec/etc/client.keys
name="${1:-}"
# Wazuh's own rule for agent names; reject anything else before it reaches a command.
[[ "${name}" =~ ^[A-Za-z0-9._-]{2,128}$ ]] || {
  echo "usage: $0 NAME   (2-128 characters: letters, digits, . _ -)" >&2; exit 1; }

key_line() { docker exec "${MANAGER}" awk -v n="${name}" '$2 == n' "${KEYS}"; }

if [[ -z "$(key_line)" ]]; then
  # "any": the agent may connect from any source address (VPN addresses can change).
  docker exec "${MANAGER}" /var/ossec/bin/manage_agents -a any -n "${name}" >/dev/null
fi
line="$(key_line)"
[[ "$(wc -l <<<"${line}")" -eq 1 ]] && [[ -n "${line}" ]] || {
  echo "could not find exactly one key for ${name} in the manager's ${KEYS}" >&2; exit 1; }
echo "agent $(cut -d' ' -f1 <<<"${line}") ${name}: key printed to stdout" >&2
printf '%s\n' "${line}"
