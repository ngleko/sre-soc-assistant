<#
.SYNOPSIS
  Remove the Wazuh agent installed by Install-WazuhAgent.ps1, and what it left. The agent's entry
  stays on the manager until removed there (manage_agents -r, or the dashboard).
#>
$ErrorActionPreference = 'Stop'
$dir = "${env:ProgramFiles(x86)}\ossec-agent"
$log = "$env:ProgramData\socassist\wazuh-agent-install.log"
New-Item -ItemType Directory -Force -Path (Split-Path $log) | Out-Null
$keys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
$product = Get-ItemProperty $keys -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -eq 'Wazuh Agent' } | Select-Object -First 1
if ($product) {
    Stop-Service WazuhSvc -ErrorAction SilentlyContinue
    $p = Start-Process msiexec.exe -ArgumentList '/x', $product.PSChildName, '/qn', '/norestart' -Wait -PassThru
    if ($p.ExitCode -notin 0, 1605, 3010) { Add-Content $log "$(Get-Date -Format o) FAILED: uninstall exited $($p.ExitCode)"; exit 1 }
}
# The MSI leaves the agent's keys, configuration and logs behind.
# Windows may hold the folder a few seconds after msiexec: try again before giving up.
foreach ($i in 1..10) {
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $dir
    if (-not (Test-Path $dir)) { break }
    Start-Sleep -Seconds 2
}
if (Test-Path "$dir\client.keys") { Add-Content $log "$(Get-Date -Format o) FAILED: $dir\client.keys is still there"; exit 1 }
Add-Content $log "$(Get-Date -Format o) uninstalled$(if (Test-Path $dir) { " ($dir left, empty)" })"
exit 0
