# PREPARED — NOT EXECUTED
# TrustEdge physical strong detector test: bounded TCP connect attempts to a CLOSED
# lab gateway port (SYN then RST). Intent: hard_rule_check SYN_FLOOD when
#   syn_count > 100  AND  max(total_packets * tcp_fraction - syn_count, 0) < 10
# in one physical 60s window, with LIVE=0 (no enforcement).
#
# Uses the same destination port repeatedly so PORT_SCAN entropy stays low.
# Caps keep total packets << VOLUME_ANOMALY threshold (5000).

[CmdletBinding()]
param(
    [string]$ExpectedIp = "192.168.10.79",
    [string]$ExpectedMac = "84:2a:fd:92:ae:91",
    [string]$TargetHost = "192.168.10.1",
    [int]$TargetPort = 9,
    [int]$MaxSeconds = 30,
    [int]$MaxAttempts = 120,
    [int]$DelayMs = 50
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

Write-Host "=== PREPARED strong SYN probe — safety gate ===" -ForegroundColor Yellow
Write-Host "Lab-only closed-port connect attempts. Not a port scan (single dport)."

if ($TargetHost -notin $AllowedTargets) {
    throw "Refusing: target $TargetHost is not in allow-list ($($AllowedTargets -join ', '))."
}
if ($TargetHost -notmatch '^192\.168\.10\.\d+$') {
    throw "Refusing: target must be on 192.168.10.0/24."
}
if ($TargetPort -eq 22 -or $TargetPort -eq 53 -or $TargetPort -eq 80 -or $TargetPort -eq 443 -or $TargetPort -eq 5001) {
    throw "Refusing: port $TargetPort is a service port; use a closed lab port (default 9)."
}
if ($MaxSeconds -lt 1 -or $MaxSeconds -gt 45) {
    throw "Refusing: MaxSeconds must be 1..45 (got $MaxSeconds)."
}
if ($MaxAttempts -lt 101 -or $MaxAttempts -gt 200) {
    throw "Refusing: MaxAttempts must be 101..200 to approach SYN_FLOOD (>100) without volume flood."
}

$localIp = Get-PrimaryIPv4
$localMac = Get-MacForIp $localIp
Write-Host "Local IP=$localIp MAC=$localMac"
Write-Host "Expected IP=$ExpectedIp MAC=$ExpectedMac"
Write-Host "Target=${TargetHost}:${TargetPort} (expect ConnectionRefused) MaxSeconds=$MaxSeconds MaxAttempts=$MaxAttempts"

if ($localIp -ne $ExpectedIp) {
    throw "Refusing: local IP $localIp != expected $ExpectedIp."
}
if (-not $localMac -or $localMac -ne $ExpectedMac.ToLowerInvariant()) {
    throw "Refusing: local MAC '$localMac' != expected '$ExpectedMac'."
}

Write-Host ""
Write-Host "WARNING: Will attempt up to $MaxAttempts TCP connects to CLOSED port ${TargetHost}:${TargetPort}." -ForegroundColor Yellow
Write-Host "CLOSE Chrome / updates / sync for ~60s so background TCP does not dilute the SYN-only window." -ForegroundColor Yellow
Write-Host "Physical LIVE must remain 0 (observation only; no nft quarantine)." -ForegroundColor Yellow
Write-Host "Press Ctrl+C to stop early. Continuing in 5 seconds..." -ForegroundColor Yellow
Start-Sleep -Seconds 5

$deadline = [DateTime]::UtcNow.AddSeconds($MaxSeconds)
$attempts = 0
$refused = 0
$other = 0
$sw = [System.Diagnostics.Stopwatch]::StartNew()

try {
    while ([DateTime]::UtcNow -lt $deadline -and $attempts -lt $MaxAttempts) {
        $attempts++
        $client = New-Object System.Net.Sockets.TcpClient
        try {
            # Short connect to closed port → outbound SYN (+ RST from peer). Client rarely sends non-SYN.
            $iar = $client.BeginConnect($TargetHost, $TargetPort, $null, $null)
            $ok = $iar.AsyncWaitHandle.WaitOne(800, $false)
            if ($ok -and $client.Connected) {
                $other++
                $client.Close()
            } else {
                $refused++
                try { $client.Close() } catch {}
            }
        } catch {
            $refused++
            try { $client.Close() } catch {}
        } finally {
            try { $client.Dispose() } catch {}
        }
        Start-Sleep -Milliseconds $DelayMs
    }
} finally {
    $sw.Stop()
    Write-Host ""
    Write-Host "=== STOPPED / COMPLETE ===" -ForegroundColor Green
    Write-Host "ElapsedSec=$([math]::Round($sw.Elapsed.TotalSeconds,1)) Attempts=$attempts RefusedOrTimeout=$refused ConnectedUnexpected=$other"
    Write-Host "No cleanup required (no listening sockets, no files, no firewall changes)."
    Write-Host "If ConnectedUnexpected > 0, port may be open — abort further runs and re-verify TargetPort."
}
