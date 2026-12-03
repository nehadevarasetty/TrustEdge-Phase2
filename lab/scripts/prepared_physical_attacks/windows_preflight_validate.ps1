#Requires -Version 5.1
<#
.SYNOPSIS
  Read-only Windows preflight for TrustEdge physical mild/strong scripts.

.DESCRIPTION
  Run on the Windows test laptop. Does NOT send attack traffic.
  Validates: PowerShell version, parser of prepared scripts, adapter/MAC/IP,
  gateway/route toward 192.168.10.1, and optional reachability of :8080.

.NOTES
  Expected Windows NIC MAC: 84:2a:fd:92:ae:91
  Expected IoT gateway:     192.168.10.1 (Pi eth1)
#>
[CmdletBinding()]
param(
    [string]$ScriptDir = $PSScriptRoot,
    [string]$ExpectedMac = "84:2a:fd:92:ae:91"
)

$ErrorActionPreference = "Stop"
$ExpectedMac = ($ExpectedMac -replace '[^0-9a-fA-F]', '').ToLower()
Write-Host "=== TrustEdge Windows preflight (READ-ONLY) ==="
Write-Host "PSVersion=$($PSVersionTable.PSVersion) Edition=$($PSVersionTable.PSEdition)"
Write-Host "ScriptDir=$ScriptDir"

function Test-Parse([string]$Path) {
    $tokens = $null; $errors = $null
    [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$errors) | Out-Null
    if ($errors -and $errors.Count -gt 0) {
        Write-Host "PARSE_FAIL $Path"
        $errors | ForEach-Object { Write-Host "  $_" }
        return $false
    }
    Write-Host "PARSE_OK $Path"
    return $true
}

$mild = Join-Path $ScriptDir "mild_if_http_burst.ps1"
$strong = Join-Path $ScriptDir "strong_syn_probe.ps1"
$self = $MyInvocation.MyCommand.Path
$ok = $true
$ok = (Test-Parse $mild) -and $ok
$ok = (Test-Parse $strong) -and $ok
$ok = (Test-Parse $self) -and $ok

Write-Host ""
Write-Host "=== Adapters ==="
Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | Format-Table Name, InterfaceDescription, MacAddress, Status -AutoSize

$match = Get-NetAdapter | Where-Object {
    (($_.MacAddress -replace '[-:]', '').ToLower()) -eq $ExpectedMac
}
if (-not $match) {
    Write-Host "MAC_NOT_FOUND expected=$ExpectedMac"
    $ok = $false
} else {
    Write-Host "MAC_OK adapter=$($match.Name) mac=$($match.MacAddress)"
    $ip = Get-NetIPAddress -InterfaceIndex $match.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -like '192.168.10.*' } |
        Select-Object -First 1
    if (-not $ip) {
        Write-Host "IP_NOT_ON_IOT_LAN (want 192.168.10.0/24 on this adapter)"
        $ok = $false
    } else {
        Write-Host "IP_OK $($ip.IPAddress)/$($ip.PrefixLength)"
    }
    $route = Get-NetRoute -InterfaceIndex $match.ifIndex -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
        Sort-Object RouteMetric | Select-Object -First 1
    if ($route) {
        Write-Host "DEFAULT_GW $($route.NextHop) metric=$($route.RouteMetric)"
        if ($route.NextHop -ne '192.168.10.1') {
            Write-Host "GATEWAY_UNEXPECTED want=192.168.10.1 got=$($route.NextHop)"
            $ok = $false
        } else {
            Write-Host "GATEWAY_OK"
        }
    } else {
        Write-Host "NO_DEFAULT_ROUTE on adapter"
        $ok = $false
    }
}

Write-Host ""
Write-Host "=== VPN / alternate interfaces (informational) ==="
Get-NetIPAddress -AddressFamily IPv4 | Where-Object {
    $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*'
} | Format-Table InterfaceAlias, IPAddress, PrefixLength -AutoSize

Write-Host ""
Write-Host "=== Reachability (read-only probes) ==="
try {
    $ping = Test-Connection -ComputerName 192.168.10.1 -Count 2 -Quiet
    Write-Host "PING_GATEWAY $(if ($ping) { 'OK' } else { 'FAIL' })"
    if (-not $ping) { $ok = $false }
} catch {
    Write-Host "PING_GATEWAY ERROR $($_.Exception.Message)"
    $ok = $false
}
try {
    $r = Invoke-WebRequest -Uri "http://192.168.10.1:8080/" -Method GET -TimeoutSec 5 -UseBasicParsing
    Write-Host "HTTP_8080 status=$($r.StatusCode)"
} catch {
    Write-Host "HTTP_8080 $($_.Exception.Message)"
    Write-Host "HTTP_8080_NOTE: timeout/refused here is a reachability finding only; it does not modify Pi services."
}

Write-Host ""
Write-Host "=== Result ==="
if ($ok) {
    Write-Host "PREFLIGHT_PASS - safe to consider mild test after Pi monitor also passes."
    exit 0
} else {
    Write-Host "PREFLIGHT_FAIL - do not run mild/strong until fixed."
    exit 1
}
