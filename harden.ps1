<#
.SYNOPSIS
    Hardens Windows 10/11 networking and a few risky defaults, without breaking everyday use.

.DESCRIPTION
    Every change is recorded in backup.json first, so undo.ps1 can put things back.
    Nothing is downloaded and nothing is sent anywhere.

.EXAMPLE
    .\harden.ps1 -WhatIf      # preview only, changes nothing
    .\harden.ps1              # apply (run PowerShell as Administrator)
    .\harden.ps1 -SkipDns     # everything except the DNS change
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [switch]$SkipDns,                 # keep your current DNS servers
    [switch]$RequireEncryptedDns,     # never fall back to plain DNS (can break hotel/train Wi-Fi login pages)
    [switch]$SkipAppFirewallRules,    # leave app firewall rules as they are
    [string]$BackupPath               # default: backup.json next to this script
)
if (-not $BackupPath) { $BackupPath = Join-Path $PSScriptRoot 'backup.json' }

$ErrorActionPreference = 'Stop'
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin -and -not $WhatIfPreference) {
    Write-Warning 'Please run PowerShell as Administrator (or add -WhatIf to just preview).'
    return
}

# ---------- backup helpers: remember the original state once, never overwrite it ----------
$backup = if (Test-Path $BackupPath) { Get-Content $BackupPath -Raw | ConvertFrom-Json } else { $null }
$state = [ordered]@{
    Registry       = [System.Collections.ArrayList]@($backup.Registry       | Where-Object { $_ })
    Dns            = [System.Collections.ArrayList]@($backup.Dns            | Where-Object { $_ })
    FirewallRules  = [System.Collections.ArrayList]@($backup.FirewallRules  | Where-Object { $_ })
    DisabledRules  = [System.Collections.ArrayList]@($backup.DisabledRules  | Where-Object { $_ })
    CreatedRules   = [System.Collections.ArrayList]@($backup.CreatedRules   | Where-Object { $_ })
}

# Written after every record, before the change it describes, so an interrupted run can still be undone.
function Save-Backup {
    if ($WhatIfPreference) { return }
    [pscustomobject]$state | ConvertTo-Json -Depth 4 | Set-Content -Path $BackupPath -Encoding UTF8 -ErrorAction Stop
}

function Get-RegValue($Path, $Name) {
    try { (Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop).$Name } catch { $null }
}
function Set-RegDword($Path, $Name, $Value) {
    $key = "$Path\$Name"
    if ($WhatIfPreference) {
        $now = Get-RegValue $Path $Name
        if ($now -ne $Value) { Write-Host "What if: set $key = $Value (now: $(if ($null -eq $now) { 'not set' } else { $now }))" }
        return
    }
    if (-not ($state.Registry | Where-Object { "$($_.Path)\$($_.Name)" -eq $key })) {
        [void]$state.Registry.Add([pscustomobject]@{ Path = $Path; Name = $Name; Value = (Get-RegValue $Path $Name) })
        Save-Backup
    }
    if (-not (Test-Path $Path)) { New-Item -Path $Path -Force | Out-Null }
    New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType DWord -Force | Out-Null
}
function Step($Title, [scriptblock]$Body) {
    Write-Host "`n>> $Title" -ForegroundColor Cyan
    try { & $Body; Write-Host '   done' -ForegroundColor Green }
    catch { Write-Host "   skipped: $($_.Exception.Message)" -ForegroundColor Yellow }
}

# ---------- 0. Safety net: a System Restore point ----------
Step 'Create a System Restore point' {
    if ($PSCmdlet.ShouldProcess('System', 'Create restore point')) {
        Checkpoint-Computer -Description 'Before safe-windows-hardening' -RestorePointType MODIFY_SETTINGS
    }
}

# ---------- 1. DNS: Quad9 + Cloudflare (both block known malware), encrypted where Windows supports it ----------
if (-not $SkipDns) {
    $dnsV4 = '9.9.9.9', '1.1.1.2', '149.112.112.112', '1.0.0.2'
    $dnsV6 = '2620:fe::fe', '2606:4700:4700::1112', '2620:fe::9', '2606:4700:4700::1002'
    $doh = @{
        '9.9.9.9' = 'https://dns.quad9.net/dns-query'; '149.112.112.112' = 'https://dns.quad9.net/dns-query'
        '2620:fe::fe' = 'https://dns.quad9.net/dns-query'; '2620:fe::9' = 'https://dns.quad9.net/dns-query'
        '1.1.1.2' = 'https://security.cloudflare-dns.com/dns-query'; '1.0.0.2' = 'https://security.cloudflare-dns.com/dns-query'
        '2606:4700:4700::1112' = 'https://security.cloudflare-dns.com/dns-query'
        '2606:4700:4700::1002' = 'https://security.cloudflare-dns.com/dns-query'
    }

    Step 'Teach Windows the encrypted (DoH) address of each DNS server' {
        if (-not (Get-Command Add-DnsClientDohServerAddress -ErrorAction SilentlyContinue)) {
            throw 'this Windows version has no built-in DNS-over-HTTPS (Windows 11 needed); plain DNS will be used'
        }
        foreach ($ip in $doh.Keys) {
            $dohArgs = @{ ServerAddress = $ip; DohTemplate = $doh[$ip]; AutoUpgrade = $true; AllowFallbackToUdp = (-not $RequireEncryptedDns) }
            if (Get-DnsClientDohServerAddress -ServerAddress $ip -ErrorAction SilentlyContinue) { Set-DnsClientDohServerAddress @dohArgs | Out-Null }
            else { Add-DnsClientDohServerAddress @dohArgs | Out-Null }
        }
    }

    Step 'Point every physical network adapter at Quad9 + Cloudflare' {
        foreach ($nic in Get-NetAdapter -Physical) {
            $current = (Get-DnsClientServerAddress -InterfaceIndex $nic.ifIndex).ServerAddresses
            if ($current | Where-Object { $_ -match '^(127\.|::ffff:127\.|::1$)' }) {
                Write-Host "   $($nic.Name): a VPN or DNS app manages this adapter (local DNS address) - left alone" -ForegroundColor Yellow
                continue
            }
            if (-not ($state.Dns | Where-Object { $_.Guid -eq $nic.InterfaceGuid })) {
                $v4 = Get-RegValue "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$($nic.InterfaceGuid)" 'NameServer'
                $v6 = Get-RegValue "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\$($nic.InterfaceGuid)" 'NameServer'
                [void]$state.Dns.Add([pscustomobject]@{ Guid = $nic.InterfaceGuid; Name = $nic.Name; IPv4 = "$v4"; IPv6 = "$v6" })
                Save-Backup
            }
            Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses ($dnsV4 + $dnsV6)
            if (-not $WhatIfPreference) { Write-Host "   $($nic.Name): set" }
        }
        Clear-DnsClientCache
    }
}

# ---------- 2. Stop "who is that?" broadcasts attackers can answer ----------
Step 'Turn off LLMNR (name lookups shouted to the local network)' {
    Set-RegDword 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast' 0
}

Step 'Turn off NetBIOS over TCP/IP on every adapter' {
    foreach ($k in Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces') {
        Set-RegDword $k.PSPath.Replace('Microsoft.PowerShell.Core\Registry::HKEY_LOCAL_MACHINE', 'HKLM:') 'NetbiosOptions' 2
    }
    Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=TRUE' | ForEach-Object {
        Invoke-CimMethod -InputObject $_ -MethodName SetTcpipNetbios -Arguments @{ TcpipNetbiosOptions = [uint32]2 } | Out-Null
    }
}

# ---------- 3. Firewall: close doors you don't use on public Wi-Fi ----------
Step 'Block incoming mDNS on public networks' {
    $name = 'SafeHardening-Block-mDNS-In-Public'
    if (-not (Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue)) {
        if (-not $WhatIfPreference) { [void]$state.CreatedRules.Add($name); Save-Backup }
        New-NetFirewallRule -Name $name -DisplayName 'Block mDNS inbound (Public)' -Direction Inbound `
            -Protocol UDP -LocalPort 5353 -Profile Public -Action Block | Out-Null
    }
}

Step 'Close Network Discovery over Teredo' {
    $rules = Get-NetFirewallRule -Name 'NETDIS-SSDPSrv-In-UDP-Teredo', 'NETDIS-UPnPHost-In-TCP-Teredo' -ErrorAction SilentlyContinue |
        Where-Object Enabled -eq 'True'
    foreach ($r in $rules) {
        if ($state.DisabledRules -notcontains $r.Name) { [void]$state.DisabledRules.Add($r.Name); Save-Backup }
        Disable-NetFirewallRule -Name $r.Name
    }
}

if (-not $SkipAppFirewallRules) {
    Step 'Let apps accept incoming connections only on Private (home) networks' {
        # App-made "allow" rules for a specific program. Windows' own grouped rules and
        # program-wide service rules (often VPNs) are not touched.
        $rules = Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True |
            Where-Object { -not $_.Group -and ($_.Profile -eq 'Any' -or $_.Profile.ToString() -match 'Public') }
        foreach ($r in $rules) {
            $program = ($r | Get-NetFirewallApplicationFilter).Program
            if (-not $program -or $program -eq 'Any') { continue }
            $old = $r.Profile.ToString()
            $new = if ($old -eq 'Any') { 'Private' } else { ($old -split ',\s*' | Where-Object { $_ -ne 'Public' }) -join ',' }
            if (-not $new) { $new = 'Private' }
            if (-not ($state.FirewallRules | Where-Object Name -eq $r.Name)) {
                [void]$state.FirewallRules.Add([pscustomobject]@{ Name = $r.Name; Profile = $old })
                Save-Backup
            }
            Set-NetFirewallRule -Name $r.Name -Profile $new
            Write-Host "   $($r.DisplayName): $old -> $new"
        }
    }
}

# ---------- 4. Risky defaults nobody misses ----------
Step 'Turn off Remote Assistance invitations' {
    Set-RegDword 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' 'fAllowToGetHelp' 0
    $rules = Get-NetFirewallRule -Group '@FirewallAPI.dll,-33002' -ErrorAction SilentlyContinue | Where-Object Enabled -eq 'True'
    foreach ($r in $rules) {
        if ($state.DisabledRules -notcontains $r.Name) { [void]$state.DisabledRules.Add($r.Name); Save-Backup }
        Disable-NetFirewallRule -Name $r.Name
    }
}

Step 'Turn off AutoPlay and AutoRun for USB sticks and discs' {
    Set-RegDword 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers' 'DisableAutoplay' 1
    Set-RegDword 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun' 255
}

Step 'Stop other machines talking to your Print Spooler (local printing still works)' {
    Set-RegDword 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers' 'RegisterSpoolerRemoteRpcEndPoint' 2
    Restart-Service Spooler -Force
}

# ---------- save the backup ----------
if (-not $WhatIfPreference) {
    Save-Backup
    Write-Host "`nAll set. Original settings saved to $BackupPath (keep it for undo.ps1)." -ForegroundColor Green
    Write-Host 'Restart once so every adapter picks up the NetBIOS change.'
} else {
    Write-Host "`nPreview finished. Nothing was changed." -ForegroundColor Green
}
