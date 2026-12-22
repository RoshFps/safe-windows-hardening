<#
.SYNOPSIS
    Read-only security check-up. Changes nothing, needs no admin rights.
.PARAMETER HtmlReport
    Also save the result as a web page you can keep or print, for example -HtmlReport before.html
.PARAMETER Json
    Print the result as JSON instead of a table, for use in other scripts.
.EXAMPLE
    .\check.ps1
.EXAMPLE
    .\check.ps1 -HtmlReport before.html
#>
[CmdletBinding()]
param([string]$HtmlReport, [switch]$Json)

# Find out about a wrong path now, not after all the checks have run
if ($HtmlReport) {
    $HtmlReport = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($HtmlReport)
    if (-not (Test-Path -LiteralPath (Split-Path $HtmlReport) -PathType Container)) { throw "The folder for the report does not exist: $(Split-Path $HtmlReport)" }
}

function Get-RegValue($Path, $Name) {
    try { (Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop).$Name } catch { $null }
}
$results = [System.Collections.ArrayList]@()
function Test-Item($Area, $What, [bool]$Ok, $Fix) {
    [void]$results.Add([pscustomobject]@{
        Status = if ($Ok) { 'OK' } else { 'FIX' }; Area = $Area; Check = $What; 'How to fix' = if ($Ok) { '' } else { $Fix }
    })
}

# --- Windows' built-in protections (turn these on in Windows Security if they show FIX) ---
Test-Item 'Base' 'Secure Boot is on' ((Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' 'UEFISecureBootEnabled') -eq 1) 'Turn on in your BIOS/UEFI settings'
$dg = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard -ErrorAction SilentlyContinue
Test-Item 'Base' 'Memory integrity is running' ($dg.SecurityServicesRunning -contains 2) 'Windows Security > Device security > Core isolation'
Test-Item 'Base' 'Login secrets are protected (LSA)' ((Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RunAsPPL') -in 1, 2) 'Windows Security > Device security > Core isolation > Local Security Authority protection'
$bl = (New-Object -ComObject Shell.Application).NameSpace('C:').Self.ExtendedProperty('System.Volume.BitLockerProtection')
Test-Item 'Base' 'C: drive is encrypted' ($bl -in 1, 3, 6) 'Settings > Privacy & security > Device encryption (or BitLocker)'
Test-Item 'Base' 'Firewall is on for every network type' (-not (Get-NetFirewallProfile | Where-Object { -not $_.Enabled })) 'Windows Security > Firewall & network protection'
Test-Item 'Base' 'Remote Desktop is off' ((Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections') -eq 1) 'Settings > System > Remote Desktop (if you do not use it)'
Test-Item 'Base' 'Old SMBv1 file sharing is not installed' (-not (Get-Service mrxsmb10 -ErrorAction SilentlyContinue)) 'Turn Windows features on or off > untick SMB 1.0'
Test-Item 'Base' 'File extensions are visible' ((Get-RegValue 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced' 'HideFileExt') -eq 0) 'File Explorer > View > Show > File name extensions'

# --- What harden.ps1 sets ---
$safeDns = '9.9.9.9', '149.112.112.112', '1.1.1.2', '1.0.0.2', '1.1.1.3', '1.0.0.3'
$dnsOk = $true
foreach ($nic in Get-NetAdapter -Physical | Where-Object Status -eq 'Up') {
    $first = (Get-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4).ServerAddresses | Select-Object -First 1
    if ($first -notin $safeDns -and $first -notmatch '^127\.') { $dnsOk = $false }
}
Test-Item 'harden' 'DNS blocks known malware sites' $dnsOk 'Run harden.ps1 (or use a VPN with malware filtering on)'
Test-Item 'harden' 'LLMNR is off' ((Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast') -eq 0) 'Run harden.ps1'
$nb = Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces' | Where-Object { (Get-RegValue $_.PSPath 'NetbiosOptions') -ne 2 }
Test-Item 'harden' 'NetBIOS is off on every adapter' (-not $nb) 'Run harden.ps1'
Test-Item 'harden' 'Incoming mDNS blocked on public Wi-Fi' ([bool](Get-NetFirewallRule -Direction Inbound -Action Block -Enabled True | Where-Object { $_.Profile.ToString() -match 'Public|Any' } | Get-NetFirewallPortFilter | Where-Object LocalPort -eq '5353')) 'Run harden.ps1'
Test-Item 'harden' 'Network Discovery over Teredo is closed' (-not (Get-NetFirewallRule -Name 'NETDIS-SSDPSrv-In-UDP-Teredo', 'NETDIS-UPnPHost-In-TCP-Teredo' -ErrorAction SilentlyContinue | Where-Object Enabled -eq 'True')) 'Run harden.ps1'
$openApps = Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True | Where-Object { -not $_.Group -and ($_.Profile -eq 'Any' -or $_.Profile.ToString() -match 'Public') } |
    Where-Object { $p = ($_ | Get-NetFirewallApplicationFilter).Program; $p -and $p -ne 'Any' }
Test-Item 'harden' "No apps accept connections on public Wi-Fi ($(@($openApps).Count) found)" (-not $openApps) 'Run harden.ps1'
Test-Item 'harden' 'Remote Assistance is off' ((Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' 'fAllowToGetHelp') -eq 0) 'Run harden.ps1'
Test-Item 'harden' 'AutoPlay is off' ((Get-RegValue 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers' 'DisableAutoplay') -eq 1) 'Run harden.ps1'
Test-Item 'harden' 'Print Spooler refuses remote connections' ((Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers' 'RegisterSpoolerRemoteRpcEndPoint') -eq 2) 'Run harden.ps1'

$fix = @($results | Where-Object Status -eq 'FIX').Count

if ($HtmlReport) {
    function Protect($Text) { [System.Net.WebUtility]::HtmlEncode([string]$Text) }
    $sections = foreach ($area in @(@('Base', 'Built into Windows'), @('harden', 'Set by harden.ps1'))) {
        $rows = foreach ($r in $results | Where-Object Area -eq $area[0]) {
            '<tr><td><span class="{0}">{1}</span></td><td>{2}</td><td>{3}</td></tr>' -f $r.Status.ToLower(), $r.Status, (Protect $r.Check), (Protect $r.'How to fix')
        }
        '<h2>{0}</h2><table><tr><th>Status</th><th>Check</th><th>How to fix</th></tr>{1}</table>' -f $area[1], ($rows -join '')
    }
    $page = @"
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Windows security check-up</title><style>
body { margin: 0; background: #f4f6f8; color: #1c2430; font: 15px/1.5 "Segoe UI", system-ui, sans-serif; }
main { max-width: 900px; margin: 0 auto; padding: 28px 18px; }
h1 { font-size: 24px; margin: 0; } h2 { font-size: 17px; margin: 26px 0 8px; } p { color: #55606f; margin: 4px 0; }
.score { font-size: 20px; color: #1c2430; margin-top: 14px; }
table { width: 100%; border-collapse: collapse; background: #fff; }
th, td { text-align: left; padding: 8px 10px; border: 1px solid #d9dfe6; vertical-align: top; } th { background: #edf0f4; font-size: 13px; }
.ok, .fix { display: inline-block; width: 44px; text-align: center; border-radius: 4px; font-weight: 600; font-size: 13px; }
.ok { background: #cdeed6; color: #12522a; } .fix { background: #b3261e; color: #fff; }
</style></head><body><main>
<h1>Windows security check-up</h1>
<p>$(Get-Date -Format 'yyyy-MM-dd HH:mm'). Read-only check, nothing was changed.</p>
<p class="score">$($results.Count - $fix) of $($results.Count) checks are OK</p>
$($sections -join "`n")
<p>This page lists weak spots of one PC. Keep it to yourself.</p>
</main></body></html>
"@
    [System.IO.File]::WriteAllText($HtmlReport, $page, (New-Object System.Text.UTF8Encoding $false))
}

if ($Json) {
    ConvertTo-Json -InputObject @($results | Select-Object Status, Area, Check, @{ Name = 'HowToFix'; Expression = { $_.'How to fix' } })
    return
}
$results | Format-Table -AutoSize -Wrap
if ($HtmlReport) { Write-Host "Report saved to $HtmlReport" }
if ($fix) { Write-Host "$fix thing(s) to fix." -ForegroundColor Yellow } else { Write-Host 'Looking good - nothing to fix.' -ForegroundColor Green }
