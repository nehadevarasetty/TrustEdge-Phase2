# PREPARED - NOT EXECUTED
# TrustEdge physical mild anomaly: short HTTP burst to lab gateway only.
# Intent: soft IsolationForest feature shift (score may or may not reach 0.70).
# Does NOT intentionally trigger hard rules (keeps pkt << 5000, syn moderate, few dports).
#
# Fixed identity and target (not overridable):
#   Laptop  192.168.10.79 / 84:2a:fd:92:ae:91 (same adapter)
#   Gateway 192.168.10.1:8080 via that adapter's route
#
# Timing: MaxSeconds bounds the experiment loop only (after the 5s countdown).
# Preflight probe and countdown are outside MaxSeconds.
# Max in-flight timeout overshoot: TimeoutSec is floor(remainingMs/1000) capped at 2,
# so an in-flight request may complete at most ~2s after the deadline (never unbounded).

[CmdletBinding()]
param(
    [int]$MaxSeconds = 45,
    [int]$MaxRequests = 120,
    [int]$DelayMs = 200
)

$ErrorActionPreference = "Stop"

# Fixed - not parameters; cannot be overridden to bypass safety gates.
$ExpectedIp = "192.168.10.79"
$ExpectedMac = "84:2a:fd:92:ae:91"
$TargetHost = "192.168.10.1"
$TargetPort = 8080

function Normalize-Mac([string]$Mac) {
    if (-not $Mac) { return $null }
    return ($Mac -replace "-", ":").ToLowerInvariant()
}

function Resolve-LabIdentity {
    # Exact adapter: ExpectedIp AND ExpectedMac on the SAME InterfaceIndex.
    # Do not pick an arbitrary lowest-metric adapter.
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

    # Route to gateway must egress via that same interface / source IP.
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

Write-Host "=== PREPARED mild IF HTTP burst - safety gate ===" -ForegroundColor Yellow
Write-Host "Fixed target http://${TargetHost}:${TargetPort}/ only. Identity+route checks are not overridable."
Write-Host "Note: MaxSeconds=$MaxSeconds applies to the experiment loop only (not preflight or countdown)."
Write-Host "Note: Max in-flight TimeoutSec overshoot after deadline is at most 2 seconds."

if ($TargetHost -ne "192.168.10.1") {
    throw "Refusing: internal TargetHost must be 192.168.10.1."
}
if ($TargetPort -ne 8080) {
    throw "Refusing: internal TargetPort must be 8080."
}
if ($MaxSeconds -lt 1 -or $MaxSeconds -gt 45) {
    throw "Refusing: MaxSeconds must be 1..45 (got $MaxSeconds)."
}
if ($MaxRequests -lt 1 -or $MaxRequests -gt 120) {
    throw "Refusing: MaxRequests must be 1..120 (got $MaxRequests)."
}
if ($DelayMs -lt 100 -or $DelayMs -gt 5000) {
    throw "Refusing: DelayMs must be 100..5000 (got $DelayMs). Minimum rate limit is 100ms between requests."
}

$identity = Resolve-LabIdentity
Write-Host "Lab adapter ifIndex=$($identity.InterfaceIndex) alias=$($identity.InterfaceAlias) IP=$($identity.Ip) MAC=$($identity.Mac)"
Write-Host "Expected IP=$ExpectedIp MAC=$ExpectedMac"
Write-Host "Target=http://${TargetHost}:${TargetPort}/  MaxSeconds=$MaxSeconds MaxRequests=$MaxRequests DelayMs=$DelayMs"

# Preflight: gateway endpoint must respond before the burst (outside MaxSeconds).
$uri = "http://${TargetHost}:${TargetPort}/"
Write-Host "Preflight: probing $uri ..."
try {
    $probe = Invoke-WebRequest -Uri $uri -Method GET -TimeoutSec 3 -UseBasicParsing
    Write-Host "Preflight OK: HTTP $($probe.StatusCode) (response received - confirmed exchange)"
} catch {
    throw "Refusing: gateway endpoint $uri not reachable before burst. $($_.Exception.Message)"
}

Write-Host ""
Write-Host "WARNING: Will attempt up to $MaxRequests sequential HTTP GETs to lab gateway ${TargetHost}:${TargetPort}." -ForegroundColor Yellow
Write-Host "ML score of 0.70 or higher is NOT guaranteed. Close heavy downloads; keep Chrome idle if possible." -ForegroundColor Yellow
Write-Host "Press Ctrl+C to stop early. Continuing in 5 seconds..." -ForegroundColor Yellow
Start-Sleep -Seconds 5

$deadline = [DateTime]::UtcNow.AddSeconds($MaxSeconds)
$attempted = 0
$responseReceived = 0
$transportFailed = 0
$sw = [System.Diagnostics.Stopwatch]::StartNew()

try {
    # Single-threaded only: no jobs, runspaces, or parallel ForEach.
    while ([DateTime]::UtcNow -lt $deadline -and $attempted -lt $MaxRequests) {
        if ([DateTime]::UtcNow -ge $deadline) { break }

        # Invoke-WebRequest TimeoutSec is whole seconds. Only issue when >=1s remains
        # so overshoot cannot exceed MaxSeconds + TimeoutSec (max 2s).
        $remainingMs = [int](($deadline - [DateTime]::UtcNow).TotalMilliseconds)
        $timeoutSec = [Math]::Min(2, [Math]::Floor($remainingMs / 1000.0))
        if ($timeoutSec -lt 1) {
            break
        }

        # Attempted = Invoke-WebRequest was invoked. Confirmed transmission requires
        # evidence of a completed HTTP exchange (StatusCode). Exceptions without a
        # response are transportFailed, not responseReceived.
        $attempted++
        try {
            $resp = Invoke-WebRequest -Uri $uri -Method GET -TimeoutSec $timeoutSec -UseBasicParsing
            if ($null -ne $resp -and $null -ne $resp.StatusCode) {
                $responseReceived++
            } else {
                $transportFailed++
            }
        } catch {
            $transportFailed++
        }

        if ([DateTime]::UtcNow -ge $deadline -or $attempted -ge $MaxRequests) { break }
        $sleepMs = [Math]::Min($DelayMs, [Math]::Max(0, [int](($deadline - [DateTime]::UtcNow).TotalMilliseconds)))
        if ($sleepMs -gt 0) {
            Start-Sleep -Milliseconds $sleepMs
        }
    }
} finally {
    $sw.Stop()
    Write-Host ""
    Write-Host "=== STOPPED / COMPLETE ===" -ForegroundColor Green
    Write-Host "ElapsedSec=$([math]::Round($sw.Elapsed.TotalSeconds,1)) Attempted=$attempted ResponseReceived=$responseReceived TransportFailed=$transportFailed"
    Write-Host "Note: Attempted counts Invoke-WebRequest calls; ResponseReceived requires StatusCode evidence."
    Write-Host "No cleanup required (ephemeral HTTP clients; no persistence; Ctrl+C leaves no sockets/files)."
    Write-Host "Inform Pi operator to correlate the next physical 60s window(s)."
}
