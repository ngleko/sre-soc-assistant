# The Wazuh agent on Windows, through a fleet tool

Windows fleets are not managed with SSH and Ansible but with **Intune**, **SCCM/MECM** or a
**GPO**. This folder is the package those tools distribute: one script installs and enrols the
agent the way socassist expects it, one tells the tool whether it is installed, one removes it.

| File | Role |
|---|---|
| `build-package.sh` | Builds the package folder, on the control node |
| `Install-WazuhAgent.ps1` | Installs, enrols, enforces the settings; safe to run again |
| `Detect-WazuhAgent.ps1` | "Installed" = this version, enrolled, running: exit 0, else exit 1 |
| `Uninstall-WazuhAgent.ps1` | Removes the agent, its key and its settings |

## What the install does, and refuses

1. **The package is the expected one**: the MSI's SHA-256 is pinned in the script (taken from the
   file that matched Wazuh's published SHA-512), and its Authenticode signature must be valid
   with Wazuh's exact signer (`CN="Wazuh, Inc", O="Wazuh, Inc", …`). Anything else: refused.
2. **Enrolment only with your manager**: the agent checks the manager's certificate against the
   enrolment CA shipped in the package (`manager-ca.pem`), so a host that pretends to be the
   manager gets neither the password nor the agent.
3. **The enrolment password leaves the host** once the agent has its key. It is never on a
   command line (process list, MSI log): the agent reads it from a file readable by SYSTEM and
   administrators only, deleted afterwards.
4. **Active response is off** unless the host opts in (`-AllowActiveResponse`): the fleet does
   not decide it for every machine, and socassist acts only on hosts in its scope that accept.
5. **Workstation profile** (default): no inventory of running processes, whose command lines
   say what people do. `-Group server` keeps it.
6. **Run again, nothing moves**: an enrolled agent of this version is only checked; the service
   restarts only if a setting changes, since a restart drops its connection for a minute or two.

Exit codes: 0 installed and enrolled, 1 refused or failed. The log says why:
`%ProgramData%\socassist\wazuh-agent-install.log` (and `wazuh-agent-msi.log` next to it).

## 1. Build the package (control node)

```bash
WAZUH_ENROLMENT_PASSWORD_FILE=<file holding the vault's enrolment password> \
  deploy/windows/build-package.sh /secure/wazuh-windows deploy/ansible/artifacts/<inventory>/enrolment-ca.pem
```

The script downloads the MSI and checks it against Wazuh's SHA-512 and the pinned SHA-256. The
folder is mode 700: it holds the enrolment password. Delete it once uploaded.

## 2. Distribute it

**Intune (Win32 app).** Wrap the folder with Microsoft's `IntuneWinAppUtil.exe`
(`-c <folder> -s Install-WazuhAgent.ps1 -o <out>`), then in the app:

| Setting | Value |
|---|---|
| Install command | `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Install-WazuhAgent.ps1 -Manager <manager>` |
| Uninstall command | `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Uninstall-WazuhAgent.ps1` |
| Install behaviour | System |
| Detection rule | Custom script: `Detect-WazuhAgent.ps1`, run as 64-bit |
| Return codes | 0 success, 1 failure, 1618 retry (keep Intune's default entry: Windows Installer was busy) |

If the wrapping is done on a Windows machine, the folder's Linux mode 700 does not follow it.
Create the destination folder first and make it private **before** copying anything into it,
then delete the copy once the `.intunewin` is built:

```powershell
New-Item -ItemType Directory C:\pkg\wazuh | Out-Null
icacls C:\pkg\wazuh /inheritance:r /grant:r "${env:USERNAME}:(OI)(CI)F" "SYSTEM:(OI)(CI)F"
```

Check `IntuneWinAppUtil.exe`'s Authenticode signature before running it
(`Get-AuthenticodeSignature`: Microsoft Corporation, status Valid).

The `.intunewin` file still holds the enrolment password: keep it out of shared folders, and
rotate the password (vault, then `wazuh.yml`) if it leaks. A stolen password only lets someone
enrol a host, which then appears in Wazuh under its name; it gives no access to the others.

The device must be **joined to Microsoft Entra ID** (or hybrid-joined) and enrolled through
it. "Enroll only in device management" puts a device in Intune without an Entra identity:
Intune's agent for Win32 apps cannot get a token there, removes itself, and the app never
installs. Automatic enrolment on join needs Entra ID P1 (included in Microsoft 365 E3/E5,
Business Premium and EMS).

Assign the app as **Required** to a device group (a few pilot machines first, then the fleet),
with toast notifications hidden. Retiring a device in Intune leaves Win32 apps on it: assign it
to **Uninstall** first, then retire it, then remove its entry on the manager (section 3).

**SCCM/MECM**: a script application with the same commands and the detection script.
**GPO**: a computer startup script running the install command (it is safe to run at every boot).

## 3. Re-imaging and removal

The uninstall removes the agent's key, but the agent's entry stays on the manager
(`manage_agents -r <id>`, or the dashboard). Remove it there before the machine enrols again:
the manager refuses a second agent with the same name until the old one has been disconnected
for a while (Wazuh's protection against a host taking another's place).

## Tested

On the lab's Windows 11 Enterprise VM (`deploy/terraform/proxmox/windows.tf`), each script run as
SYSTEM as a fleet tool runs it: install and enrolment in about 30 s; detection; a second run that
changes nothing; turning active response on, then off again; uninstall, then a new enrolment once
the old entry was removed.

Through Intune end to end: the package uploaded as a Win32 app, assigned Required to all
devices, on the same VM joined to Entra ID. Intune installed it as SYSTEM and the agent
enrolled with the manager, in the `workstation` group, active response off, the password
removed from the disk. The first attempt met msiexec 1618 (Intune was updating its own agent at
the same moment): the script now passes 1618 through, so Intune retries instead of reporting a
failure.
