<#
.SYNOPSIS
  Intune detection rule (or SCCM script detection) for Install-WazuhAgent.ps1: "installed" means
  this version, enrolled and running. Prints a line and exits 0 when detected; prints nothing and
  exits 1 otherwise, so the fleet tool installs (again).
#>
$Version = '4.14.11'
$dir = "${env:ProgramFiles(x86)}\ossec-agent"
$keys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
# The version Windows records for the installed MSI (what "Programs and Features" shows).
$product = Get-ItemProperty $keys -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -eq 'Wazuh Agent' } | Select-Object -First 1
$ok = $product -and ($product.DisplayVersion -eq $Version) -and
      (Test-Path "$dir\client.keys") -and ((Get-Item "$dir\client.keys").Length -gt 0) -and
      ((Get-Service WazuhSvc -ErrorAction SilentlyContinue).Status -eq 'Running')
if ($ok) { Write-Output "Wazuh agent $Version enrolled and running"; exit 0 }
exit 1
