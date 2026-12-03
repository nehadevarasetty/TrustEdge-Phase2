# PREPARED - NOT EXECUTED (await explicit B3 execution approval)
# TrustEdge B3 physical UDP multi-port probe (conservative, bounded).
# Intent: raise destination_port_entropy; PORT_SCAN may fire if entropy > 3.5
# after mixing with background. Does NOT target SYN_FLOOD / VOLUME_ANOMALY / VPN.
#
# Fixed identity and target (not overridable):
#   Laptop  192.168.10.79 / 84:2a:fd:92:ae:91 (same adapter)
#   Gateway 192.168.10.1 UDP ports 20000-20015 via that adapter route
#
# Timing: MaxSeconds bounds the send loop only (after countdown).
# Countdown and safety/identity preflight are outside MaxSeconds.
# Hard caps: MaxDatagrams<=320, MaxSeconds<=20, DelayMs>=50 (~20 pps ceiling).
#
# Requires a fresh Pi safety attestation JSON (observer read-only check).
# Does not modify firewall, evaluator thresholds, or enforcement config.

#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$SafetyReportPath,

    [int]$MaxSeconds = 20,
    [int]$MaxDatagrams = 320,
    [int]$DelayMs = 50,
    [int]$SafetyMaxAgeMinutes = 10
)

$ErrorActionPreference = "Stop"

# Fixed - not parameters; cannot be overridden to bypass safety gates.
$ExpectedIp = "192.168.10.79"
$ExpectedMac = "84:2a:fd:92:ae:91"
$TargetHost = "192.168.10.1"
$PortFirst = 20000
$PortLast = 20015
$PerPort = 20
$Payload = [byte[]](0x54, 0x45)

function Normalize-Mac([string]$Mac) {
    if (-not $Mac) { return $null }
    return ($Mac -replace "-", ":").ToLowerInvariant()
}

function Resolve-LabIdentity {
    $addr = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop |
        Where-Object { $_.IPAddress -eq $ExpectedIp } |
        Select-Object -First 1
    if (-not $addr) {
        throw "Refusing: no adapter has IPv4 $ExpectedIp."
    }
    $adapter = Get-NetAdapter -InterfaceIndex $addr.InterfaceIndex -ErrorAction Stop
    $mac = Normalize-Mac $adapter.MacAddress
    $expected = $ExpectedMac.ToLowerInvariant()
    if (-not $mac -or $mac -ne $expected) {
        throw "Refusing: adapter ifIndex=$($addr.InterfaceIndex) has MAC '$mac' != expected '$ExpectedMac' for IP $ExpectedIp."
    }

    $route = Find-NetRoute -RemoteIPAddress $TargetHost -ErrorAction Stop |
        Select-Object -First 1
    if (-not $route) {
        throw "Refusing: Find-NetRoute to $TargetHost returned no route."
    }
    if ([int]$route.InterfaceIndex -ne [int]$addr.InterfaceIndex) {
        throw "Refusing: route to $TargetHost uses ifIndex=$($route.InterfaceIndex), not lab ifIndex=$($addr.InterfaceIndex)."
    }
    if ($route.IPAddress -and $route.IPAddress -ne $ExpectedIp) {
        throw "Refusing: route to $TargetHost sources from $($route.IPAddress), not $ExpectedIp."
    }

    return [pscustomobject]@{
        Ip             = $ExpectedIp
        Mac            = $mac
        InterfaceIndex = [int]$addr.InterfaceIndex
        InterfaceAlias = $adapter.Name
        NextHop        = $route.NextHop
    }
}

function Assert-EnforcementSafetyReport {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][int]$MaxAgeMinutes
    )
    if (-not (Test-Path -LiteralPath $Path)) {
        throw "Refusing: safety report missing at $Path. Generate on Pi observer first (read-only)."
    }
    $raw = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop
    $report = $raw | ConvertFrom-Json -ErrorAction Stop

    foreach ($key in @(
            'checked_at_utc',
            'enforcement_live',
            'live_env_is_zero',
            'marker_absent',
            'quarantine_elem_count'
        )) {
        if (-not ($report.PSObject.Properties.Name -contains $key)) {
            throw "Refusing: safety report missing field '$key'."
        }
    }

    $checked = [DateTime]::Parse(
        [string]$report.checked_at_utc,
        $null,
        [System.Globalization.DateTimeStyles]::AdjustToUniversal -bor
        [System.Globalization.DateTimeStyles]::AssumeUniversal
    )
    $ageMin = ([DateTime]::UtcNow - $checked.ToUniversalTime()).TotalMinutes
    if ($ageMin -lt 0 -or $ageMin -gt $MaxAgeMinutes) {
        throw "Refusing: safety report age_min=$ageMin outside 0..$MaxAgeMinutes (checked_at_utc=$($report.checked_at_utc))."
    }
    if ($report.enforcement_live -ne $false) {
        throw "Refusing: enforcement_live must be false (got $($report.enforcement_live))."
    }
    if ($report.live_env_is_zero -ne $true) {
        throw "Refusing: live_env_is_zero must be true."
    }
    if ($report.marker_absent -ne $true) {
        throw "Refusing: marker_absent must be true."
    }
    if ([int]$report.quarantine_elem_count -ne 0) {
        throw "Refusing: quarantine_elem_count must be 0 (got $($report.quarantine_elem_count))."
    }
    Write-Host "SAFETY_OK age_min=$([Math]::Round($ageMin, 2)) enforcement_live=false quarantine_elems=0"
}

function Dispose-UdpClient($Client) {
    if ($Client) {
        try { $Client.Close() } catch {}
        try { $Client.Dispose() } catch {}
    }
}

Write-Host "=== PREPARED B3 UDP multi-port probe - safety gate ===" -ForegroundColor Yellow
Write-Host "PSVersion=$($PSVersionTable.PSVersion) Edition=$($PSVersionTable.PSEdition)"
Write-Host "Fixed target ${TargetHost} UDP ${PortFirst}-${PortLast}. Identity+route+safety are not overridable."
Write-Host "NOTE: MaxSeconds=$MaxSeconds applies to the send loop only (not safety/identity/countdown)."
Write-Host "NOTE: No firewall changes are required; eth1 capture observes ingress even if INPUT drops non-DNS UDP."

if ($TargetHost -ne "192.168.10.1") {
    throw "Refusing: internal TargetHost must be 192.168.10.1."
}
if ($PortFirst -ne 20000 -or $PortLast -ne 20015) {
    throw "Refusing: internal port range must be 20000-20015."
}
if (($PortLast - $PortFirst + 1) * $PerPort -ne 320) {
    throw "Refusing: internal PerPort sizing must yield exactly 320 planned datagrams."
}
if ($MaxSeconds -lt 1 -or $MaxSeconds -gt 20) {
    throw "Refusing: MaxSeconds must be 1..20 (got $MaxSeconds)."
}
if ($MaxDatagrams -lt 1 -or $MaxDatagrams -gt 320) {
    throw "Refusing: MaxDatagrams must be 1..320 (got $MaxDatagrams)."
}
if ($DelayMs -lt 50 -or $DelayMs -gt 5000) {
    throw "Refusing: DelayMs must be 50..5000 (got $DelayMs). Minimum rate limit is 50ms (~20 pps)."
}
if ($SafetyMaxAgeMinutes -lt 1 -or $SafetyMaxAgeMinutes -gt 30) {
    throw "Refusing: SafetyMaxAgeMinutes must be 1..30 (got $SafetyMaxAgeMinutes)."
}

Assert-EnforcementSafetyReport -Path $SafetyReportPath -MaxAgeMinutes $SafetyMaxAgeMinutes

$identity = Resolve-LabIdentity
Write-Host "Lab adapter ifIndex=$($identity.InterfaceIndex) alias=$($identity.InterfaceAlias) IP=$($identity.Ip) MAC=$($identity.Mac) nexthop=$($identity.NextHop)"
Write-Host "Expected IP=$ExpectedIp MAC=$ExpectedMac"
Write-Host "Target=${TargetHost} UDP ${PortFirst}-${PortLast} MaxSeconds=$MaxSeconds MaxDatagrams=$MaxDatagrams DelayMs=$DelayMs PerPort=$PerPort"

# Planned attempts cannot exceed MaxDatagrams (loop also re-checks both caps).
$planned = [Math]::Min($MaxDatagrams, ($PortLast - $PortFirst + 1) * $PerPort)
if ($planned -gt 320) {
    throw "Refusing: planned datagrams $planned exceed hard ceiling 320."
}
Write-Host "Planned datagrams=$planned (hard ceiling 320)"

Write-Host ""
Write-Host "WARNING: UDP multi-port probe may raise destination_port_entropy above 3.5." -ForegroundColor Yellow
Write-Host "WARNING: If PORT_SCAN fires, logical QUARANTINE (trust=0.1) is sticky until operator lift." -ForegroundColor Yellow
Write-Host "WARNING: Physical enforcement must remain DISABLED (LIVE=0 / empty quarantine_mac)." -ForegroundColor Yellow
Write-Host "WARNING: PORT_SCAN is possible, not guaranteed (background traffic can dilute entropy)." -ForegroundColor Yellow
Write-Host "Press Ctrl+C to stop early. Continuing in 5 seconds..." -ForegroundColor Yellow
Start-Sleep -Seconds 5

$deadline = [DateTime]::UtcNow.AddSeconds($MaxSeconds)
$sent = 0
$fail = 0
$udp = $null
$sw = [System.Diagnostics.Stopwatch]::StartNew()
$burstStartUtc = [DateTime]::UtcNow

try {
    $localEp = New-Object System.Net.IPEndPoint ([System.Net.IPAddress]::Parse($ExpectedIp), 0)
    $udp = New-Object System.Net.Sockets.UdpClient
    $udp.Client.Bind($localEp)
    $bound = [System.Net.IPEndPoint]$udp.Client.LocalEndPoint
    if ($bound.Address.ToString() -ne $ExpectedIp) {
        throw "Refusing: UdpClient bound to $($bound.Address) != expected $ExpectedIp."
    }
    Write-Host "BIND_OK source=$($bound.Address):$($bound.Port)"

    # Single-threaded only: no jobs, runspaces, or parallel workers.
    for ($port = $PortFirst; $port -le $PortLast; $port++) {
        for ($i = 0; $i -lt $PerPort; $i++) {
            if ([DateTime]::UtcNow -ge $deadline) { break }
            if ($sent -ge $MaxDatagrams) { break }
            if ($sent -ge 320) { break }

            try {
                [void]$udp.Send($Payload, $Payload.Length, $TargetHost, $port)
                $sent++
            } catch {
                $fail++
                if ($fail -gt 5) {
                    throw "Abort: send failures=$fail"
                }
            }

            if ([DateTime]::UtcNow -ge $deadline -or $sent -ge $MaxDatagrams -or $sent -ge 320) { break }
            $remainMs = [int](($deadline - [DateTime]::UtcNow).TotalMilliseconds)
            if ($remainMs -le 0) { break }
            $sleepMs = [Math]::Min($DelayMs, $remainMs)
            if ($sleepMs -gt 0) {
                Start-Sleep -Milliseconds $sleepMs
            }
        }
        if ([DateTime]::UtcNow -ge $deadline -or $sent -ge $MaxDatagrams -or $sent -ge 320) { break }
    }
} finally {
    Dispose-UdpClient $udp
    $udp = $null
}

$sw.Stop()
$burstEndUtc = [DateTime]::UtcNow
$elapsed = $sw.Elapsed.TotalSeconds
Write-Host "DONE sent=$sent fail=$fail elapsed_s=$([Math]::Round($elapsed, 3)) burst_start_utc=$($burstStartUtc.ToString('o')) burst_end_utc=$($burstEndUtc.ToString('o'))"
Write-Host "Accounting: max_datagrams_cap=320 max_seconds_cap=20 delay_ms=$DelayMs ports=$PortFirst-$PortLast"
if ($sent -gt 320) {
    throw "INTEGRITY_FAIL: sent=$sent exceeded hard ceiling 320"
}
if ($elapsed -gt ($MaxSeconds + 1.0)) {
    # Allow 1s scheduler slack; MaxSeconds still bounds the send loop deadline.
    Write-Host "NOTE: elapsed exceeded MaxSeconds+1s slack (scheduler). Deadline still gated sends."
}
Write-Host "Observer: correlate COMPLETE window for MAC $ExpectedMac near burst_end_utc via SQLite/API/dashboard."
