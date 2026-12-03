# PREPARED — NOT EXECUTED
# TrustEdge physical mild anomaly: short HTTP burst to lab gateway only.
# Intent: soft IsolationForest feature shift (score may or may not reach 0.70).
# Does NOT intentionally trigger hard rules (keeps pkt << 5000, syn moderate, few dports).

[CmdletBinding()]
param(
    [string]$ExpectedIp = "192.168.10.79",
    [string]$ExpectedMac = "84:2a:fd:92:ae:91",
    [string]$TargetHost = "192.168.10.1",
    [int]$TargetPort = 8080,
    [int]$MaxSeconds = 45,
    [int]$MaxRequests = 120,
    [int]$DelayMs = 200
)

$ErrorActionPreference = "Stop"
$AllowedTargets = @("192.168.10.1")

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
Write-Host "This script must only target the TrustEdge IoT lab gateway."

if ($TargetHost -notin $AllowedTargets) {
    throw "Refusing: target $TargetHost is not in allow-list ($($AllowedTargets -join ', '))."
}
if ($TargetHost -notmatch '^192\.168\.10\.\d+$') {
    throw "Refusing: target must be on 192.168.10.0/24."
}
if ($MaxSeconds -lt 1 -or $MaxSeconds -gt 60) {
    throw "Refusing: MaxSeconds must be 1..60 (got $MaxSeconds)."
}
if ($MaxRequests -lt 1 -or $MaxRequests -gt 200) {
    throw "Refusing: MaxRequests must be 1..200 (got $MaxRequests)."
}

$localIp = Get-PrimaryIPv4
$localMac = Get-MacForIp $localIp
Write-Host "Local IP=$localIp MAC=$localMac"
Write-Host "Expected IP=$ExpectedIp MAC=$ExpectedMac"
Write-Host "Target=http://${TargetHost}:${TargetPort}/  MaxSeconds=$MaxSeconds MaxRequests=$MaxRequests"

if ($localIp -ne $ExpectedIp) {
    throw "Refusing: local IP $localIp != expected $ExpectedIp."
}
if (-not $localMac -or $localMac -ne $ExpectedMac.ToLowerInvariant()) {
    throw "Refusing: local MAC '$localMac' != expected '$ExpectedMac'."
}

Write-Host ""
Write-Host "WARNING: Will send up to $MaxRequests HTTP GETs to lab gateway $TargetHost." -ForegroundColor Yellow
Write-Host "Close heavy downloads; keep Chrome idle if possible." -ForegroundColor Yellow
Write-Host "Press Ctrl+C to stop early. Continuing in 5 seconds..." -ForegroundColor Yellow
Start-Sleep -Seconds 5

$uri = "http://${TargetHost}:${TargetPort}/"
$deadline = [DateTime]::UtcNow.AddSeconds($MaxSeconds)
$sent = 0
$ok = 0
$fail = 0
$sw = [System.Diagnostics.Stopwatch]::StartNew()

try {
    while ([DateTime]::UtcNow -lt $deadline -and $sent -lt $MaxRequests) {
        $sent++
        try {
            $resp = Invoke-WebRequest -Uri $uri -Method GET -TimeoutSec 2 -UseBasicParsing
            if ($resp.StatusCode -ge 200 -and $resp.StatusCode -lt 500) { $ok++ } else { $fail++ }
        } catch {
            $fail++
        }
        Start-Sleep -Milliseconds $DelayMs
    }
} finally {
    $sw.Stop()
    Write-Host ""
    Write-Host "=== STOPPED / COMPLETE ===" -ForegroundColor Green
    Write-Host "ElapsedSec=$([math]::Round($sw.Elapsed.TotalSeconds,1)) Sent=$sent Ok=$ok Fail=$fail"
    Write-Host "No cleanup required (ephemeral HTTP clients; no persistence)."
    Write-Host "Inform Pi operator to correlate the next physical 60s window(s)."
}
