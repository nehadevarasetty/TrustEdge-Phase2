# PREPARED — NOT EXECUTED
# TrustEdge physical mild anomaly: short HTTP burst to lab gateway only.
# Intent: soft IsolationForest feature shift (score may or may not reach 0.70).
# Does NOT intentionally trigger hard rules (keeps pkt << 5000, syn moderate, few dports).
#
# Fixed identity and target (not overridable):
#   Laptop  192.168.10.79 / 84:2a:fd:92:ae:91
#   Gateway 192.168.10.1:8080
#
# Timing: MaxSeconds bounds the experiment loop only (after the 5s countdown).
# Preflight probe and countdown are outside MaxSeconds.

[CmdletBinding()]
param(
    [int]$MaxSeconds = 45,
    [int]$MaxRequests = 120,
    [int]$DelayMs = 200
)

$ErrorActionPreference = "Stop"

# Fixed — not parameters; cannot be overridden to bypass safety gates.
$ExpectedIp = "192.168.10.79"
$ExpectedMac = "84:2a:fd:92:ae:91"
$TargetHost = "192.168.10.1"
$TargetPort = 8080

function Get-PrimaryIPv4 {
    Get-NetIPAddress -AddressFamily IPv4 |
        Where-Object {
            $_.IPAddress -notlike "127.*" -and
            $_.PrefixOrigin -ne "WellKnown"
        } |
        Sort-Object -Property InterfaceMetric |
        Select-Object -First 1 -ExpandProperty IPAddress
}

function Get-MacForIp([string]$Ip) {
    $cfg = Get-NetIPConfiguration | Where-Object {
        $_.IPv4Address.IPAddress -contains $Ip -or
        ($_.IPv4Address | ForEach-Object { $_.IPAddress }) -contains $Ip
    } | Select-Object -First 1
    if (-not $cfg) { return $null }
    $mac = (Get-NetAdapter -InterfaceIndex $cfg.InterfaceIndex -ErrorAction SilentlyContinue).MacAddress
    if (-not $mac) { return $null }
    return ($mac -replace "-", ":").ToLowerInvariant()
}

Write-Host "=== PREPARED mild IF HTTP burst — safety gate ===" -ForegroundColor Yellow
Write-Host "Fixed target http://${TargetHost}:${TargetPort}/ only. Identity checks are not overridable."
Write-Host "Note: MaxSeconds=$MaxSeconds applies to the experiment loop only (not preflight or countdown)."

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

$localIp = Get-PrimaryIPv4
$localMac = Get-MacForIp $localIp
Write-Host "Local IP=$localIp MAC=$localMac"
Write-Host "Expected IP=$ExpectedIp MAC=$ExpectedMac"
Write-Host "Target=http://${TargetHost}:${TargetPort}/  MaxSeconds=$MaxSeconds MaxRequests=$MaxRequests DelayMs=$DelayMs"

if ($localIp -ne $ExpectedIp) {
    throw "Refusing: local IP $localIp != expected $ExpectedIp."
}
if (-not $localMac -or $localMac -ne $ExpectedMac.ToLowerInvariant()) {
    throw "Refusing: local MAC '$localMac' != expected '$ExpectedMac'."
}

# Preflight: gateway endpoint must respond before the burst (outside MaxSeconds).
$uri = "http://${TargetHost}:${TargetPort}/"
Write-Host "Preflight: probing $uri ..."
try {
    $probe = Invoke-WebRequest -Uri $uri -Method GET -TimeoutSec 3 -UseBasicParsing
    Write-Host "Preflight OK: HTTP $($probe.StatusCode)"
} catch {
    throw "Refusing: gateway endpoint $uri not reachable before burst. $($_.Exception.Message)"
}

Write-Host ""
Write-Host "WARNING: Will send up to $MaxRequests sequential HTTP GETs to lab gateway $TargetHost`:$TargetPort." -ForegroundColor Yellow
Write-Host "ML score >= 0.70 is NOT guaranteed. Close heavy downloads; keep Chrome idle if possible." -ForegroundColor Yellow
Write-Host "Press Ctrl+C to stop early. Continuing in 5 seconds..." -ForegroundColor Yellow
Start-Sleep -Seconds 5

$deadline = [DateTime]::UtcNow.AddSeconds($MaxSeconds)
$sent = 0
$ok = 0
$fail = 0
$sw = [System.Diagnostics.Stopwatch]::StartNew()

try {
    # Single-threaded only: no jobs, runspaces, or parallel ForEach.
    while ([DateTime]::UtcNow -lt $deadline -and $sent -lt $MaxRequests) {
        if ([DateTime]::UtcNow -ge $deadline) { break }

        # Invoke-WebRequest TimeoutSec is whole seconds. Only issue a request when
        # at least 1s remains so the timeout cannot extend substantially past deadline.
        $remainingMs = [int](($deadline - [DateTime]::UtcNow).TotalMilliseconds)
        $timeoutSec = [Math]::Min(2, [Math]::Floor($remainingMs / 1000.0))
        if ($timeoutSec -lt 1) {
            # Insufficient time for a bounded request — stop without counting.
            break
        }

        # Count only requests that are actually issued.
        $sent++
        try {
            $resp = Invoke-WebRequest -Uri $uri -Method GET -TimeoutSec $timeoutSec -UseBasicParsing
            if ($resp.StatusCode -ge 200 -and $resp.StatusCode -lt 500) { $ok++ } else { $fail++ }
        } catch {
            $fail++
        }

        if ([DateTime]::UtcNow -ge $deadline -or $sent -ge $MaxRequests) { break }
        $sleepMs = [Math]::Min($DelayMs, [Math]::Max(0, [int](($deadline - [DateTime]::UtcNow).TotalMilliseconds)))
        if ($sleepMs -gt 0) {
            Start-Sleep -Milliseconds $sleepMs
        }
    }
} finally {
    $sw.Stop()
    Write-Host ""
    Write-Host "=== STOPPED / COMPLETE ===" -ForegroundColor Green
    Write-Host "ElapsedSec=$([math]::Round($sw.Elapsed.TotalSeconds,1)) Sent=$sent Ok=$ok Fail=$fail"
    Write-Host "No cleanup required (ephemeral HTTP clients; no persistence)."
    Write-Host "Inform Pi operator to correlate the next physical 60s window(s)."
}
