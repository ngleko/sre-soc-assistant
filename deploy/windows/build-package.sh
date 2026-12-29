#!/usr/bin/env bash
# Build the Windows agent package folder that Intune (Win32 app), SCCM/MECM or a GPO distributes:
#
#   build-package.sh OUT_DIR MANAGER_CA_PEM
#
# OUT_DIR receives the MSI (downloaded, checked against Wazuh's published SHA-512 and the SHA-256
# pinned in Install-WazuhAgent.ps1), the three scripts, the manager's CA certificate and
# enrolment.pass. The enrolment password is read from the file named by WAZUH_ENROLMENT_PASSWORD_FILE,
# else from standard input (not echoed). OUT_DIR is mode 700: it holds that password. Wrap it with
# Microsoft's IntuneWinAppUtil for Intune (README.md); delete it once uploaded.
set -euo pipefail
umask 077

[[ $# -eq 2 ]] || { sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
out=$1 ca=$2
here=$(cd "$(dirname "$0")" && pwd)

msi=$(sed -n "s/^\$Msi = '\(.*\)'/\1/p" "$here/Install-WazuhAgent.ps1")
sha256=$(sed -n "s/^\$MsiSha256 = '\(.*\)'/\1/p" "$here/Install-WazuhAgent.ps1" | tr 'A-F' 'a-f')
version=$(sed -n "s/^\$Version = '\(.*\)'/\1/p" "$here/Install-WazuhAgent.ps1")
[[ -n "$msi" ]] && [[ -n "$sha256" ]] && [[ -n "$version" ]] || { echo "cannot read the pinned MSI from Install-WazuhAgent.ps1" >&2; exit 1; }
grep -q 'BEGIN CERTIFICATE' "$ca" || { echo "$ca is not a PEM certificate" >&2; exit 1; }

mkdir -p "$out"; chmod 700 "$out"
if [[ ! -f "$out/$msi" ]]; then
  curl -fsSL --proto =https --tlsv1.2 -o "$out/$msi.part" "https://packages.wazuh.com/4.x/windows/$msi"
  published=$(curl -fsSL --proto =https --tlsv1.2 \
    "https://packages.wazuh.com/4.x/checksums/wazuh/$version/$msi.sha512" | awk '{print $1}')
  echo "$published  $out/$msi.part" | sha512sum -c --quiet - || { echo "SHA-512 differs from Wazuh's" >&2; exit 1; }
  mv "$out/$msi.part" "$out/$msi"
fi
echo "$sha256  $out/$msi" | sha256sum -c --quiet - || { echo "SHA-256 differs from the pinned one" >&2; exit 1; }

cp "$here/Install-WazuhAgent.ps1" "$here/Uninstall-WazuhAgent.ps1" "$here/Detect-WazuhAgent.ps1" "$out/"
cp "$ca" "$out/manager-ca.pem"

if [[ -n "${WAZUH_ENROLMENT_PASSWORD_FILE:-}" ]]; then
  pass=$(cat "$WAZUH_ENROLMENT_PASSWORD_FILE")
else
  read -r -s -p "Wazuh enrolment password: " pass; echo >&2
fi
[[ ${#pass} -ge 16 ]] || { echo "enrolment password shorter than 16 characters" >&2; exit 1; }
printf '%s' "$pass" > "$out/enrolment.pass"
unset pass

echo "package ready in $out (holds the enrolment password: delete it once uploaded)"
ls -l "$out"
