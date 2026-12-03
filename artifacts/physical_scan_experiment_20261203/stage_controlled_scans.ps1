# TrustEdge PHYSICAL scan experiment — Windows laptop ONLY
# Target locked to authorized lab gateway 192.168.10.1
# Does NOT scan the LAN range. Does NOT use -A / flood / exploit scripts.
#
# Prerequisites: Nmap installed; run as Administrator for -sS (or use -sT).
# Identity gate: adapter must be 192.168.10.79 / 84:2a:fd:92:ae:91

[CmdletBinding()]
param(
    [ValidateSet('stage1','stage2','stage3')]
    [string]$Stage = 'stage1',
    [switch]$TcpConnectFallback
)

$ErrorActionPreference = 'Stop'
$ExpectedIp = '192.168.10.79'
$ExpectedMac = '84:2a:fd:92:ae:91'
$Target = '192.168.10.1'

function Normalize-Mac([string]$Mac) {
    if (-not $Mac) { return $null }
    return ($Mac -replace '-', ':').ToLowerInvariant()
}

function Assert-LabIdentity {
    $addr = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop |
        Where-Object { $_.IPAddress -eq $ExpectedIp } | Select-Object -First 1
    if (-not $addr) { throw "Refusing: no adapter has $ExpectedIp" }
    $adapter = Get-NetAdapter -InterfaceIndex $addr.InterfaceIndex -ErrorAction Stop
    $mac = Normalize-Mac $adapter.MacAddress
    if ($mac -ne $ExpectedMac.ToLowerInvariant()) {
        throw "Refusing: MAC $mac != $ExpectedMac"
    }
    $route = Find-NetRoute -RemoteIPAddress $Target -ErrorAction Stop | Select-Object -First 1
    if ([int]$route.InterfaceIndex -ne [int]$addr.InterfaceIndex) {
        throw "Refusing: route to $Target not via lab adapter"
    }
    Write-Host "Identity OK ip=$ExpectedIp mac=$mac if=$($adapter.Name)" -ForegroundColor Green
}

Assert-LabIdentity
$nmap = Get-Command nmap -ErrorAction SilentlyContinue
if (-not $nmap) { throw 'nmap not found on PATH' }

$scanType = if ($TcpConnectFallback) { '-sT' } else { '-sS' }
# Bounded: <=50 ports keeps pure-SYN below SYN_FLOOD (>100) while H can exceed 3.5
$common = @($scanType, '-Pn', '-T2', '--max-retries', '0', '--host-timeout', '45s', '-p', '20-69', $Target)

Write-Host "Stage=$Stage target=$Target ports=20-69 timing=T2 max-retries=0" -ForegroundColor Yellow
Write-Host "Command: nmap $($common -join ' ')"

switch ($Stage) {
    'stage1' {
        & nmap @common
    }
    'stage2' {
        # Two sequential passes from this terminal (still one source MAC)
        1..2 | ForEach-Object {
            Write-Host "Pass $_/2" -ForegroundColor Cyan
            & nmap @common
        }
    }
    'stage3' {
        # Three concurrent jobs — still only target 192.168.10.1
        $jobs = 1..3 | ForEach-Object {
            Start-Job -ScriptBlock {
                param($ArgsList)
                & nmap @ArgsList
            } -ArgumentList (,$common)
        }
        $jobs | Wait-Job | Receive-Job
        $jobs | Remove-Job -Force
    }
}

Write-Host "Done. Stop here and wait for Pi 60s window(s) before next stage." -ForegroundColor Green
