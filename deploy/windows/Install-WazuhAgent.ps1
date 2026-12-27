<#
.SYNOPSIS
  Install and enrol the Wazuh agent on a Windows workstation or server, the way socassist expects
  it: the package checked, enrolment only with the real manager, active response off unless
  asked for, the enrolment password gone once the agent is enrolled.

.DESCRIPTION
  Made for a fleet tool that runs it as SYSTEM: an Intune Win32 app, an SCCM/MECM application, a
  GPO startup script. The package folder (deploy/windows/build-package.sh) holds this script, the
  MSI, the manager's CA certificate (manager-ca.pem) and the enrolment password (enrolment.pass).

  Safe to run again: an enrolled agent of this version is only checked and its settings enforced.
  Exit codes: 0 installed and enrolled; 1 refused or failed (the log says why); 1618 another
  installation was running, try again later (Intune's default "retry" code); 3010 is never
  returned (no reboot needed).

.PARAMETER Manager
  The Wazuh manager's address, as the agent reaches it (events on 1514, enrolment on 1515).

.PARAMETER Group
  The agent's Wazuh group, which is also its profile: workstation (default) or server.

.PARAMETER AllowActiveResponse
  Let the manager run active-response commands on this host (socassist's executor needs it).
  Off by default: a host opts in, the fleet does not decide it for every host.

.EXAMPLE
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Install-WazuhAgent.ps1 -Manager wazuh.corp.example
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [ValidatePattern('^[A-Za-z0-9.:-]+$')] [string] $Manager,
    [ValidateSet('workstation', 'server')] [string] $Group = 'workstation',
    [switch] $AllowActiveResponse
)
$ErrorActionPreference = 'Stop'

# The one MSI this script installs: Wazuh 4.14.11, the manager's version. Its SHA-256 was taken
# from the file that matched Wazuh's published SHA-512
# (packages.wazuh.com/4.x/checksums/wazuh/4.14.11/wazuh-agent-4.14.11-1.msi.sha512).
$Version = '4.14.11'
$Msi = 'wazuh-agent-4.14.11-1.msi'
$MsiSha256 = '6927D6579A87C8AD2DE09DEC99BFBFB233271260BC670FBA6199555313EBBB4B'
# The code-signing certificate's whole subject, as Windows reads it on that MSI (no final dot).
$Signer = 'CN="Wazuh, Inc", O="Wazuh, Inc", L=Campbell, S=California, C=US'

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$dir = "${env:ProgramFiles(x86)}\ossec-agent"
$logDir = "$env:ProgramData\socassist"
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$log = "$logDir\wazuh-agent-install.log"
function Say([string] $m) { $line = "$(Get-Date -Format o) $m"; Add-Content -Path $log -Value $line; Write-Output $line }
function Fail([string] $m, [int] $code = 1) { Say "FAILED: $m"; Remove-Item -Force -ErrorAction SilentlyContinue "$dir\authd.pass"; exit $code }

# Only SYSTEM or an administrator: the agent runs as SYSTEM and its files must be theirs.
$me = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not ([Security.Principal.WindowsPrincipal] $me).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Fail 'run as SYSTEM or as an administrator'
}
Say "install as $($me.Name): manager $Manager, group $Group, active response $(if ($AllowActiveResponse) {'ON'} else {'off'})"

# 1. The package: the files are there, the MSI is the expected one and signed by Wazuh.
foreach ($f in $Msi, 'manager-ca.pem') { if (-not (Test-Path "$here\$f")) { Fail "missing $f next to this script" } }
$hash = (Get-FileHash -Algorithm SHA256 "$here\$Msi").Hash
if ($hash -ne $MsiSha256) { Fail "$Msi has SHA-256 $hash, expected $MsiSha256" }
$sig = Get-AuthenticodeSignature "$here\$Msi"
if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -cne $Signer) {
    Fail "$Msi signature: $($sig.Status), $($sig.SignerCertificate.Subject)"
}

# 2. Already enrolled with this version? Then only enforce the settings below.
$keys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
# The version Windows records for the installed MSI (what "Programs and Features" shows).
$product = Get-ItemProperty $keys -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -eq 'Wazuh Agent' } | Select-Object -First 1
$installed = $product -and ($product.DisplayVersion -eq $Version)
$enrolled = (Test-Path "$dir\client.keys") -and ((Get-Item "$dir\client.keys").Length -gt 0)
if (-not $installed) {
    # The password is not on the command line (process list, MSI log): the agent reads it from
    # authd.pass, written below before the service first starts.
    $msiLog = "$logDir\wazuh-agent-msi.log"
    $msiArgs = @('/i', "`"$here\$Msi`"", '/qn', '/norestart', '/l*v', "`"$msiLog`"",
        "WAZUH_MANAGER=$Manager", "WAZUH_REGISTRATION_SERVER=$Manager", "WAZUH_AGENT_GROUP=$Group",
        "WAZUH_AGENT_NAME=$env:COMPUTERNAME")
    $p = Start-Process msiexec.exe -ArgumentList $msiArgs -Wait -PassThru
    # 1618: Windows Installer is busy with another package (common right after a device joins).
    # Passed through as is, so the fleet tool retries instead of marking the install failed.
    if ($p.ExitCode -eq 1618) { Fail "another installation is running (msiexec 1618): try again later" 1618 }
    if ($p.ExitCode -notin 0, 3010) { Fail "msiexec exited $($p.ExitCode) (log: $msiLog)" }
    Say "installed $Msi"
}

# 3. Settings, enforced on every run: enrolment against the manager's CA, active response, data
#    kept to what the profile needs. Computed first: the service restarts only if something
#    changes, since a restart drops the connection and the manager holds the old one a while.
$conf = "$dir\ossec.conf"
$before = Get-Content $conf -Raw
$text = $before
$ca = "<server_ca_path>$dir\manager-ca.pem</server_ca_path>"
if ($text -match '<server_ca_path>[^<]*</server_ca_path>') {
    $text = $text -replace '<server_ca_path>[^<]*</server_ca_path>', $ca
} elseif ($text -match '<enrollment>') {
    $text = $text -replace '<enrollment>', "<enrollment>`r`n      $ca"
} else {
    Fail 'no <enrollment> block in ossec.conf: the MSI did not take the manager settings'
}
$ar = if ($AllowActiveResponse) { 'no' } else { 'yes' }
$text = [regex]::Replace($text, '(<active-response>\s*<disabled>)(yes|no)(</disabled>)', "`${1}$ar`${3}")
if ($text -notmatch "<active-response>\s*<disabled>$ar</disabled>") {
    $text = $text -replace '(</ossec_config>\s*)$', "  <active-response>`r`n    <disabled>$ar</disabled>`r`n  </active-response>`r`n`$1"
}
if ($Group -eq 'workstation') {
    # No inventory of running processes: their command lines say what people do.
    $text = $text -replace '<processes>yes</processes>', '<processes>no</processes>'
}
$caChanged = -not (Test-Path "$dir\manager-ca.pem") -or
    (Get-FileHash "$dir\manager-ca.pem").Hash -ne (Get-FileHash "$here\manager-ca.pem").Hash
$changed = (-not $enrolled) -or $caChanged -or ($text -cne $before)

# 4. Apply, stopped: the CA (enrolment talks only to a manager it signed) and, until enrolled,
#    the password, both readable by SYSTEM and administrators only; then the settings.
if ($changed) {
    Stop-Service WazuhSvc -ErrorAction SilentlyContinue
    Copy-Item -Force "$here\manager-ca.pem" "$dir\manager-ca.pem"
    if (-not $enrolled) {
        if (-not (Test-Path "$here\enrolment.pass")) { Fail 'missing enrolment.pass (needed once, to enrol)' }
        Copy-Item -Force "$here\enrolment.pass" "$dir\authd.pass"
    }
    foreach ($f in "$dir\manager-ca.pem", "$dir\authd.pass") {
        if (Test-Path $f) { icacls.exe $f /inheritance:r /grant 'SYSTEM:F' /grant '*S-1-5-32-544:F' | Out-Null }
    }
    Set-Content -Path $conf -Value $text -Encoding ascii -NoNewline
}

# 5. Running, then, on the first run, wait for the key: the password leaves the host.
Set-Service WazuhSvc -StartupType Automatic
if ((Get-Service WazuhSvc).Status -ne 'Running') { Start-Service WazuhSvc }
if (-not $enrolled) {
    $deadline = (Get-Date).AddSeconds(120)
    while (-not ((Test-Path "$dir\client.keys") -and ((Get-Item "$dir\client.keys").Length -gt 0))) {
        if ((Get-Date) -gt $deadline) {
            $why = Get-Content "$dir\ossec.log" -Tail 200 | Select-String 'enroll|authd|certificate|ERROR' | Select-Object -Last 5
            Fail "not enrolled after 120 s: $($why -join ' | ')"
        }
        Start-Sleep -Seconds 3
    }
    Say 'enrolled'
} elseif (-not $changed) {
    Say 'settings already in place: service left running'
}
Remove-Item -Force -ErrorAction SilentlyContinue "$dir\authd.pass"
Say "ok: Wazuh agent $Version running, active response $(if ($AllowActiveResponse) {'ON'} else {'off'})"
exit 0
