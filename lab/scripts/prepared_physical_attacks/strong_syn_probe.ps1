# PREPARED - NOT EXECUTED
# TrustEdge physical strong detector test: bounded TCP connect attempts to a CLOSED
# lab gateway port (SYN then RST). Intent: hard_rule_check SYN_FLOOD when
#   syn_count > 100  AND  max(total_packets * tcp_fraction - syn_count, 0) < 10
# in one physical 60s window, with LIVE=0 (no enforcement).
#
# Fixed identity and target (not overridable):
#   Laptop  192.168.10.79 / 84:2a:fd:92:ae:91 (same adapter + route)
#   Gateway 192.168.10.1:9 (must be closed / explicit connection refused)
#
# WARNING: A successful hard-rule trigger sets desired_tier=QUARANTINE and trust=0.1
# logically even while physical enforcement remains disabled (LIVE=0).
# Reaching MaxAttempts does NOT guarantee SYN_FLOOD - background TCP can dilute the window.

[CmdletBinding()]
param(
    [int]$MaxSeconds = 30,
    [int]$MaxAttempts = 120,
    [int]$DelayMs = 50
)

$ErrorActionPreference = "Stop"

# Fixed - not parameters; cannot be overridden to bypass safety gates.
$ExpectedIp = "192.168.10.79"
$ExpectedMac = "84:2a:fd:92:ae:91"
$TargetHost = "192.168.10.1"
$TargetPort = 9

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
    }
}

function Get-DeepestException([System.Exception]$Ex) {
    $cur = $Ex
    while ($cur.InnerException) { $cur = $cur.InnerException }
    return $cur
}

function Test-IsExplicitConnectionRefused([System.Exception]$Ex) {
    # Only explicit Windows connection-refused / WSAECONNREFUSED (10061) => Closed.
    # Generic "No connection could be made" without refused semantics => Unknown.
    if (-not $Ex) { return $false }
    $deep = Get-DeepestException $Ex
    if ($deep -is [System.Net.Sockets.SocketException]) {
        $sock = [System.Net.Sockets.SocketException]$deep
        if ($sock.SocketErrorCode -eq [System.Net.Sockets.SocketError]::ConnectionRefused) {
            return $true
        }
        if ($sock.ErrorCode -eq 10061) {
            return $true
        }
    }
    $msg = $Ex.Message
    if ($Ex.InnerException) { $msg = $Ex.InnerException.Message }
    if ($msg -match '(?i)WSAECONNREFUSED') { return $true }
    if ($msg -match '(?i)actively refused') { return $true }
    if ($msg -match '(?i)connection was refused') { return $true }
    return $false
}

function Dispose-TcpAttempt($Client, $IAsyncResult) {
    if ($IAsyncResult -and $IAsyncResult.AsyncWaitHandle) {
        try { $IAsyncResult.AsyncWaitHandle.Close() } catch {}
    }
    if ($Client) {
        try { $Client.Close() } catch {}
        try { $Client.Dispose() } catch {}
    }
}

function Test-ClosedPort([string]$HostName, [int]$Port) {
    # Returns hashtable: State = Closed|Open|Unknown, Detail = string
    $client = $null
    $iar = $null
    try {
        $client = New-Object System.Net.Sockets.TcpClient
        $iar = $client.BeginConnect($HostName, $Port, $null, $null)
        $completed = $iar.AsyncWaitHandle.WaitOne(1500, $false)
        if (-not $completed) {
            return @{ State = "Unknown"; Detail = "connect timeout - cannot establish closed-port state" }
        }
        try {
            $client.EndConnect($iar) | Out-Null
            if ($client.Connected) {
                return @{ State = "Open"; Detail = "TCP connected - port is open" }
            }
            return @{ State = "Unknown"; Detail = "completed without Connected=true" }
        } catch {
            if (Test-IsExplicitConnectionRefused $_.Exception) {
                return @{ State = "Closed"; Detail = $_.Exception.Message }
            }
            return @{ State = "Unknown"; Detail = $_.Exception.Message }
        }
    } finally {
        Dispose-TcpAttempt $client $iar
    }
}

Write-Host "=== PREPARED strong SYN probe - safety gate ===" -ForegroundColor Yellow
Write-Host "Fixed target ${TargetHost}:${TargetPort} only. Identity+route checks are not overridable."
Write-Host "Lab-only closed-port connect attempts. Not a port scan (single fixed dport)."

if ($TargetHost -ne "192.168.10.1") {
    throw "Refusing: internal TargetHost must be 192.168.10.1."
}
if ($TargetPort -ne 9) {
    throw "Refusing: internal TargetPort must be 9."
}
if ($MaxSeconds -lt 1 -or $MaxSeconds -gt 45) {
    throw "Refusing: MaxSeconds must be 1..45 (got $MaxSeconds)."
}
if ($MaxAttempts -lt 101 -or $MaxAttempts -gt 200) {
    throw "Refusing: MaxAttempts must be 101..200 to approach SYN_FLOOD (greater than 100) without volume flood (got $MaxAttempts)."
}
if ($DelayMs -lt 20 -or $DelayMs -gt 1000) {
    throw "Refusing: DelayMs must be 20..1000 (got $DelayMs)."
}

$identity = Resolve-LabIdentity
Write-Host "Lab adapter ifIndex=$($identity.InterfaceIndex) alias=$($identity.InterfaceAlias) IP=$($identity.Ip) MAC=$($identity.Mac)"
Write-Host "Expected IP=$ExpectedIp MAC=$ExpectedMac"
Write-Host "Target=${TargetHost}:${TargetPort} MaxSeconds=$MaxSeconds MaxAttempts=$MaxAttempts DelayMs=$DelayMs"

# Gateway ICMP reachability (does not prove port state).
Write-Host "Preflight: ping $TargetHost ..."
$ping = Test-Connection -ComputerName $TargetHost -Count 1 -Quiet -ErrorAction SilentlyContinue
if (-not $ping) {
    throw "Refusing: gateway $TargetHost did not respond to ping."
}
Write-Host "Preflight: ping OK"

# Closed-port verification - only explicit ConnectionRefused => Closed; else abort.
Write-Host "Preflight: verifying ${TargetHost}:${TargetPort} is CLOSED ..."
$probe = Test-ClosedPort -HostName $TargetHost -Port $TargetPort
Write-Host "Preflight port state=$($probe.State) detail=$($probe.Detail)"
if ($probe.State -eq "Open") {
    throw "Refusing: port ${TargetHost}:${TargetPort} is OPEN. Aborting - do not probe open services."
}
if ($probe.State -ne "Closed") {
    throw "Refusing: cannot establish closed-port state for ${TargetHost}:${TargetPort} ($($probe.Detail)). Open/timeout/unreachable/filtered/ambiguous abort preflight."
}

Write-Host ""
Write-Host "WARNING: Will attempt up to $MaxAttempts sequential TCP connects to CLOSED ${TargetHost}:${TargetPort}." -ForegroundColor Yellow
Write-Host "WARNING: Reaching MaxAttempts does NOT guarantee SYN_FLOOD; background TCP can prevent the hard rule." -ForegroundColor Yellow
Write-Host "WARNING: If SYN_FLOOD fires, the laptop may become logically QUARANTINED (trust=0.1) even though" -ForegroundColor Yellow
Write-Host "         physical enforcement must remain DISABLED (LIVE=0 / no nft quarantine)." -ForegroundColor Yellow
Write-Host "CLOSE Chrome / updates / sync for about 60s so background TCP does not dilute the SYN-only window." -ForegroundColor Yellow
Write-Host "Press Ctrl+C to stop early. Continuing in 5 seconds..." -ForegroundColor Yellow
Start-Sleep -Seconds 5

$deadline = [DateTime]::UtcNow.AddSeconds($MaxSeconds)
$attempts = 0
$refused = 0
$timeouts = 0
$opened = 0
$otherErr = 0
$sw = [System.Diagnostics.Stopwatch]::StartNew()

try {
    # Single-threaded only: no jobs, runspaces, or parallel workers.
    while ([DateTime]::UtcNow -lt $deadline -and $attempts -lt $MaxAttempts) {
        if ([DateTime]::UtcNow -ge $deadline) { break }
        $attempts++
        $client = $null
        $iar = $null
        $classified = $false
        try {
            $client = New-Object System.Net.Sockets.TcpClient
            $iar = $client.BeginConnect($TargetHost, $TargetPort, $null, $null)
            $waitMs = [Math]::Min(800, [Math]::Max(50, [int](($deadline - [DateTime]::UtcNow).TotalMilliseconds)))
            $completed = $iar.AsyncWaitHandle.WaitOne($waitMs, $false)
            if (-not $completed) {
                $timeouts++
                $classified = $true
            } else {
                try {
                    $client.EndConnect($iar) | Out-Null
                    if ($client.Connected) {
                        $opened++
                        $classified = $true
                        throw "ABORT: unexpected open connection to ${TargetHost}:${TargetPort} mid-run."
                    }
                    $otherErr++
                    $classified = $true
                } catch {
                    if ($_.Exception.Message -match 'ABORT:') { throw }
                    if (-not $classified) {
                        if (Test-IsExplicitConnectionRefused $_.Exception) {
                            $refused++
                        } else {
                            $otherErr++
                        }
                        $classified = $true
                    }
                }
            }
        } catch {
            if ($_.Exception.Message -match 'ABORT:') { throw }
            if (-not $classified) {
                $otherErr++
                $classified = $true
            }
        } finally {
            Dispose-TcpAttempt $client $iar
        }
        if ([DateTime]::UtcNow -ge $deadline -or $attempts -ge $MaxAttempts) { break }
        $sleepMs = [Math]::Min($DelayMs, [Math]::Max(0, [int](($deadline - [DateTime]::UtcNow).TotalMilliseconds)))
        if ($sleepMs -gt 0) {
            Start-Sleep -Milliseconds $sleepMs
        }
    }
} finally {
    $sw.Stop()
    Write-Host ""
    Write-Host "=== STOPPED / COMPLETE ===" -ForegroundColor Green
    Write-Host "ElapsedSec=$([math]::Round($sw.Elapsed.TotalSeconds,1)) Attempts=$attempts"
    Write-Host "ConnectionRefused=$refused Timeouts=$timeouts OpenedUnexpected=$opened OtherErrors=$otherErr"
    Write-Host "Note: MaxAttempts reached does NOT guarantee SYN_FLOOD."
    Write-Host "No cleanup required (TcpClient/AsyncWaitHandle disposed every path; no files; no firewall changes)."
    Write-Host "If OpenedUnexpected is greater than 0, stop further runs and re-verify TargetPort=9 is closed."
}
