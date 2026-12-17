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

# Each item is restored on its own; a failure is reported and the backup is kept for another run
$failed = 0
function Restore($What, [scriptblock]$Body) {
    $ErrorActionPreference = 'Stop'
    try { & $Body }
    catch { $script:failed++; Write-Warning "Could not restore $($What): $($_.Exception.Message)" }
}

# Registry values: restore the old value, or delete it if it didn't exist before
foreach ($r in $b.Registry) {
    Restore "$($r.Path)\$($r.Name)" {
        if ($null -ne $r.Value) { New-ItemProperty -Path $r.Path -Name $r.Name -Value $r.Value -PropertyType DWord -Force | Out-Null }
        elseif ($null -ne (Get-ItemProperty -Path $r.Path -Name $r.Name -ErrorAction SilentlyContinue)) { Remove-ItemProperty -Path $r.Path -Name $r.Name }
    }
}

# DNS: back to your old servers, or back to automatic (from the router) if there were none
foreach ($d in $b.Dns) {
    Restore "DNS on $($d.Name)" {
        $nic = Get-NetAdapter -Physical | Where-Object InterfaceGuid -eq $d.Guid
        if (-not $nic) { return }
        $old = @(($d.IPv4 -split '[,\s]+') + ($d.IPv6 -split '[,\s]+') | Where-Object { $_ })
        if ($old) { Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses $old }
        else { Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ResetServerAddresses }
    }
}

# Firewall: old profiles back, disabled rules back on, our own rule removed
foreach ($f in $b.FirewallRules) {
    Restore "firewall rule $($f.Name)" {
        if (Get-NetFirewallRule -Name $f.Name -ErrorAction SilentlyContinue) { Set-NetFirewallRule -Name $f.Name -Profile $f.Profile }
    }
}
foreach ($n in $b.DisabledRules) {
    Restore "firewall rule $n" { if (Get-NetFirewallRule -Name $n -ErrorAction SilentlyContinue) { Enable-NetFirewallRule -Name $n } }
}
foreach ($n in $b.CreatedRules) {
    Restore "firewall rule $n" { if (Get-NetFirewallRule -Name $n -ErrorAction SilentlyContinue) { Remove-NetFirewallRule -Name $n } }
}

Restart-Service Spooler -Force
Clear-DnsClientCache
if ($failed) {
    Write-Warning "$failed item(s) could not be restored. The backup is kept at $BackupPath - fix the cause and run undo.ps1 again."
} elseif (-not $WhatIfPreference) {
    Rename-Item $BackupPath -NewName "$(Split-Path $BackupPath -Leaf).restored-$(Get-Date -Format yyyyMMdd-HHmmss)"
    Write-Host 'Everything is back the way it was. Restart once to finish.' -ForegroundColor Green
}
