#!/usr/bin/env bash
# Install the socassist command for every terminal of this user, no `uv run` needed:
#   * the command, with uv tool, editable: a `git pull` updates it (re-run after a dependency
#     change: the installer is idempotent);
#   * its man page (`man socassist`) and Tab completion for bash, zsh or fish;
#   * SOCA_HOME, so that from any folder socassist reads this deployment's .env and keeps its
#     state in its .data. It goes in a marked block of the shell's start-up file, replaced on
#     every run and removed by --uninstall; nothing else in the file is touched.
#
# Usage:  scripts/install.sh [--home DIR] [--shell bash|zsh|fish] [--no-profile] [--uninstall]
#   --home DIR     the deployment folder (default: this repository)
#   --shell NAME   the shell to configure (default: the login shell, $SHELL)
#   --no-profile   change no start-up file: export SOCA_HOME yourself (service units, CI)
#   --uninstall    remove the command, the man page, the completion and the block
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
HOME_DIR="${REPO}"
SHELL_NAME="$(basename "${SHELL:-bash}")"
PROFILE=1
ACTION=install
PACKAGE=sre-soc-assistant
MARK_BEGIN="# >>> socassist (scripts/install.sh) >>>"
MARK_END="# <<< socassist <<<"
DATA="${XDG_DATA_HOME:-${HOME}/.local/share}"
MAN_PAGE="${DATA}/man/man1/socassist.1"

say() { printf '\033[1;34m[socassist]\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m[socassist]\033[0m %s\n' "$*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --home) HOME_DIR="$(cd "${2:?--home needs a folder}" && pwd)"; shift 2 ;;
    --shell) SHELL_NAME="${2:?--shell needs bash, zsh or fish}"; shift 2 ;;
    --no-profile) PROFILE=0; shift ;;
    --uninstall) ACTION=uninstall; shift ;;
    -h|--help) sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown option: $1 (see --help)" ;;
  esac
done

case "${SHELL_NAME}" in
  zsh) RC="${ZDOTDIR:-${HOME}}/.zshrc" ;;
  bash) RC="${HOME}/.bashrc" ;;
  fish) RC="${XDG_CONFIG_HOME:-${HOME}/.config}/fish/conf.d/socassist.fish" ;;
  *) die "unsupported shell '${SHELL_NAME}': use --shell bash|zsh|fish, or --no-profile" ;;
esac
COMPLETION="${DATA}/socassist/completion.${SHELL_NAME}"

remove_block() {  # the marked block only, wherever it is in the file
  [[ -f "${RC}" ]] || return 0
  local tmp
  tmp="$(mktemp)"
  awk -v b="${MARK_BEGIN}" -v e="${MARK_END}" \
    '$0 == b {skip = 1; next} $0 == e {skip = 0; next} !skip' "${RC}" > "${tmp}"
  cat "${tmp}" > "${RC}"  # keeps the file's owner, mode and links
  rm -f "${tmp}"
}

if [[ "${ACTION}" = uninstall ]]; then
  command -v uv >/dev/null && uv tool uninstall "${PACKAGE}" >/dev/null 2>&1 || true
  rm -f "${MAN_PAGE}" "${COMPLETION}"
  if [[ "${PROFILE}" = 1 ]]; then
    remove_block
    [[ "${SHELL_NAME}" = fish ]] && rm -f "${RC}"
  fi
  say "Removed. Open a new terminal; ${HOME_DIR}/.env and .data are left as they were."
  exit 0
fi

# --- 1. uv ---------------------------------------------------------------------------------------
command -v uv >/dev/null || die "uv is required: https://docs.astral.sh/uv/getting-started/installation/ \
(then open a new terminal and run this script again)"

# --- 2. The command ------------------------------------------------------------------------------
say "Installing the socassist command (uv tool, editable: follows this repository)"
uv tool install --force --editable "${REPO}" >/dev/null
BIN="$(uv tool dir --bin)"
[[ -x "${BIN}/socassist" ]] || die "uv installed no ${BIN}/socassist"

# --- 3. Man page and completion ------------------------------------------------------------------
install -Dm644 "${REPO}/man/man1/socassist.1" "${MAN_PAGE}"
mkdir -p "$(dirname "${COMPLETION}")"
# Typer writes the completion of its parent shell: ask from that shell, not this bash (the
# trailing `true` stops the shell from exec-ing the command, which would hide it).
if command -v "${SHELL_NAME}" >/dev/null \
  && (cd / && "${SHELL_NAME}" -c "'${BIN}/socassist' --show-completion; true") > "${COMPLETION}" 2>/dev/null \
  && [[ -s "${COMPLETION}" ]]; then :; else
  rm -f "${COMPLETION}"
  say "No Tab completion for ${SHELL_NAME} (skipped)"
fi

# --- 4. Start-up file ----------------------------------------------------------------------------
if [[ "${PROFILE}" = 1 ]]; then
  mkdir -p "$(dirname "${RC}")"
  touch "${RC}"
  remove_block
  if [[ "${SHELL_NAME}" = fish ]]; then
    {
      echo "${MARK_BEGIN}"
      echo "set -gx SOCA_HOME '${HOME_DIR}'"
      echo "fish_add_path -g '${BIN}'"
      [[ -f "${COMPLETION}" ]] && echo "source '${COMPLETION}'"
      echo "${MARK_END}"
    } >> "${RC}"
  else
    {
      echo "${MARK_BEGIN}"
      echo "export SOCA_HOME='${HOME_DIR}'"
      echo "case \":\${PATH}:\" in *':${BIN}:'*) ;; *) export PATH='${BIN}':\"\${PATH}\" ;; esac"
      [[ -f "${COMPLETION}" ]] && echo "[ -f '${COMPLETION}' ] && . '${COMPLETION}'"
      echo "${MARK_END}"
    } >> "${RC}"
  fi
  say "SOCA_HOME=${HOME_DIR} set in ${RC}"
fi

# --- 5. Check, from another folder ---------------------------------------------------------------
version="$(cd / && SOCA_HOME="${HOME_DIR}" "${BIN}/socassist" version)"
say "Installed: ${version} (${BIN}/socassist)"
[[ -f "${HOME_DIR}/.env" ]] || say "No ${HOME_DIR}/.env yet: copy .env.example there and fill it in"
say "Open a new terminal (or: source ${RC}), then: socassist doctor"
