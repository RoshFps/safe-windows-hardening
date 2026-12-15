<#
.SYNOPSIS
    Puts back everything harden.ps1 changed, using backup.json. Run as Administrator.
.EXAMPLE
    .\undo.ps1 -WhatIf   # preview
    .\undo.ps1           # restore
#>
[CmdletBinding(SupportsShouldProcess)]
param([string]$BackupPath)
if (-not $BackupPath) { $BackupPath = Join-Path $PSScriptRoot 'backup.json' }

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin -and -not $WhatIfPreference) { Write-Warning 'Please run PowerShell as Administrator.'; return }
if (-not (Test-Path $BackupPath)) { Write-Warning "No backup found at $BackupPath - nothing to undo."; return }
$b = Get-Content $BackupPath -Raw | ConvertFrom-Json

# Registry values: restore the old value, or delete it if it didn't exist before
foreach ($r in $b.Registry) {
    if ($null -eq $r.Value) { Remove-ItemProperty -Path $r.Path -Name $r.Name -ErrorAction SilentlyContinue }
    else { New-ItemProperty -Path $r.Path -Name $r.Name -Value $r.Value -PropertyType DWord -Force | Out-Null }
}

# DNS: back to your old servers, or back to automatic (from the router) if there were none
foreach ($d in $b.Dns) {
    $nic = Get-NetAdapter -Physical | Where-Object InterfaceGuid -eq $d.Guid
    if (-not $nic) { continue }
    $old = @(($d.IPv4 -split '[,\s]+') + ($d.IPv6 -split '[,\s]+') | Where-Object { $_ })
    if ($old) { Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses $old }
    else { Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ResetServerAddresses }
}

# Firewall: old profiles back, disabled rules back on, our own rule removed
foreach ($f in $b.FirewallRules) {
    if (Get-NetFirewallRule -Name $f.Name -ErrorAction SilentlyContinue) { Set-NetFirewallRule -Name $f.Name -Profile $f.Profile }
}
foreach ($n in $b.DisabledRules) { Enable-NetFirewallRule -Name $n -ErrorAction SilentlyContinue }
foreach ($n in $b.CreatedRules)  { Remove-NetFirewallRule -Name $n -ErrorAction SilentlyContinue }

Restart-Service Spooler -Force
Clear-DnsClientCache
if (-not $WhatIfPreference) {
    Rename-Item $BackupPath -NewName "$(Split-Path $BackupPath -Leaf).restored-$(Get-Date -Format yyyyMMdd-HHmmss)"
    Write-Host 'Everything is back the way it was. Restart once to finish.' -ForegroundColor Green
}
