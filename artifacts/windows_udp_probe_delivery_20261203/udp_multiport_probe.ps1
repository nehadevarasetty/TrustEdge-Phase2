# PREPARED - NOT EXECUTED without separate explicit approval
# TrustEdge B3 physical UDP multi-port probe (bounded).
# Intent: raise destination_port_entropy / udp_fraction for one physical 60s window.
# PORT_SCAN (entropy > 3.5) is possible, not guaranteed. VOLUME_ANOMALY avoided.
#
# Fixed identity and target (not overridable):
#   Laptop  192.168.10.79 / 84:2a:fd:92:ae:91 (same adapter + route)
#   Gateway 192.168.10.1 UDP ports 20000-20015 only
#
# WARNING: If PORT_SCAN (or hard-rule path) fires, logical trust becomes 0.1 and
# desired_tier QUARANTINE even while LIVE=0 (nft quarantine_mac stays empty).
# Sticky Q requires authenticated POST /p1/devices/192.168.10.79/lift-quarantine.
#
#Requires -Version 5.1
[CmdletBinding()]
param(
    # Operator must pass this only after a fresh Pi read-only enforcement PASS
    # (or after this script's SSH safety check succeeds without needing the switch).
    [switch]$ConfirmPiSafetyOk
)

$ErrorActionPreference = 'Stop'

# Fixed - not parameters; cannot be overridden to bypass safety gates.
$ExpectedIp = '192.168.10.79'
$ExpectedMac = '84:2a:fd:92:ae:91'
$TargetHost = '192.168.10.1'
$Ports = 20000..20015
$PerPort = 20
$MaxDatagrams = 320
$MaxSeconds = 20
$DelayMs = 50
$Payload = [byte[]](0x54, 0x45)
$PiSshTarget = 'pi@192.168.31.19'
$ForbiddenPorts = @(53, 67, 500, 1194, 1701, 1723, 4500, 4789, 51820)

function Normalize-Mac([string]$Mac) {
    if (-not $Mac) { return $null }
    return ($Mac -replace '-', ':').ToLowerInvariant()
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

function Assert-PiEnforcementSafe {
    # Immediate pre-execution safety via management SSH (192.168.31.19).
    # Remote script is read-only: marker, LIVE env, state JSON, empty quarantine set.
    # Delivered as base64 to avoid PowerShell/SSH newline quoting breakage.
    # Never prints passwords, JWTs, or secrets.
    $remote = @'
set -euo pipefail
test ! -e /var/lib/trustedge/physical-enforcement.live
pid=$(systemctl show -p MainPID --value trustedge-phase1-evaluator.service)
live=$(tr "\0" "\n" < /proc/$pid/environ | sed -n "s/^TRUSTEDGE_PHYSICAL_ENFORCEMENT_LIVE=//p" | head -1)
if [ -n "$live" ] && [ "$live" != "0" ]; then echo "LIVE_NOT_ZERO"; exit 3; fi
python3 -c "import json;d=json.load(open(\"/var/lib/trustedge/physical-phase1-state.json\")); assert d.get(\"enforcement_live\") is False; print(\"state_live_false\")"
docker run --rm --network host --cap-add NET_ADMIN nicolaka/netshoot nft -j list set inet trustedge quarantine_mac >/tmp/te_udp_nft.json
python3 -c "import json;j=json.load(open(\"/tmp/te_udp_nft.json\"));e=[];
[e.extend(((x.get(\"set\") or {}).get(\"elem\") or (x.get(\"set\") or {}).get(\"elements\") or [])) for x in j.get(\"nftables\",[]) if (x.get(\"set\") or {}).get(\"name\")==\"quarantine_mac\"];
assert len(e)==0; print(\"quarantine_empty\")"
echo ENFORCEMENT_SAFE_OK
'@

    $ssh = Get-Command ssh -ErrorAction SilentlyContinue
    if ($ssh) {
        Write-Host "Enforcement safety: SSH read-only check via $PiSshTarget ..."
        $b64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($remote))
        $out = & ssh -o BatchMode=yes -o ConnectTimeout=8 -o StrictHostKeyChecking=accept-new `
            $PiSshTarget "echo $b64 | base64 -d | bash" 2>&1
        $text = ($out | Out-String)
        if ($LASTEXITCODE -ne 0 -or ($text -notmatch 'ENFORCEMENT_SAFE_OK')) {
            throw "Refusing: Pi enforcement safety SSH check failed. Output excluded secrets; exit=$LASTEXITCODE"
        }
        Write-Host "Enforcement safety: PASS (SSH)"
        return
    }

    if ($ConfirmPiSafetyOk) {
        Write-Host "Enforcement safety: SSH unavailable; accepting -ConfirmPiSafetyOk operator attestation." -ForegroundColor Yellow
        Write-Host "Operator must have verified LIVE=0, marker absent, quarantine_mac empty, enforcement_live=false immediately before this run."
        return
    }

    throw "Refusing: cannot verify Pi enforcement safety (ssh not found). Re-run after Pi PASS, with -ConfirmPiSafetyOk only if you attested LIVE=0 / marker absent / empty quarantine_mac / enforcement_live=false."
}

Write-Host '=== PREPARED B3 UDP multiport probe - safety gate ===' -ForegroundColor Yellow
Write-Host "Fixed target ${TargetHost} UDP/$($Ports[0])-$($Ports[-1]). Identity+route+caps are not overridable."
Write-Host "MaxSeconds=$MaxSeconds applies to the burst loop only (not safety check or 5s countdown)."
Write-Host "MaxDatagrams=$MaxDatagrams DelayMs=$DelayMs (~20 pps ceiling)."

if ($TargetHost -ne '192.168.10.1') {
    throw 'Refusing: internal TargetHost must be 192.168.10.1.'
}
if ($MaxDatagrams -ne 320) {
    throw "Refusing: MaxDatagrams hard-fixed at 320 (got $MaxDatagrams)."
}
if ($MaxSeconds -ne 20) {
    throw "Refusing: MaxSeconds hard-fixed at 20 (got $MaxSeconds)."
}
if ($DelayMs -ne 50) {
    throw "Refusing: DelayMs hard-fixed at 50 (got $DelayMs)."
}
if ($PerPort -ne 20 -or $Ports.Count -ne 16) {
    throw 'Refusing: port plan must be 16 ports x 20 datagrams.'
}
if (($Ports | Measure-Object -Minimum).Minimum -lt 20000 -or ($Ports | Measure-Object -Maximum).Maximum -gt 20015) {
    throw 'Refusing: ports must be exactly 20000-20015.'
}
foreach ($fp in $ForbiddenPorts) {
    if ($Ports -contains $fp) {
        throw "Refusing: forbidden port $fp in plan (DNS/DHCP/VPN)."
    }
}
if (($Ports.Count * $PerPort) -gt $MaxDatagrams) {
    throw 'Refusing: Ports*PerPort exceeds MaxDatagrams.'
}

$identity = Resolve-LabIdentity
Write-Host "Lab adapter ifIndex=$($identity.InterfaceIndex) alias=$($identity.InterfaceAlias) IP=$($identity.Ip) MAC=$($identity.Mac)"

Assert-PiEnforcementSafe

Write-Host ''
Write-Host "WARNING: Up to $MaxDatagrams UDP datagrams to $TargetHost ports $($Ports[0])-$($Ports[-1])." -ForegroundColor Yellow
Write-Host 'WARNING: PORT_SCAN may fire (entropy>3.5); sticky logical QUARANTINE possible while LIVE=0.' -ForegroundColor Yellow
Write-Host 'No firewall changes. No LIVE enable. Press Ctrl+C to abort. Continuing in 5 seconds...' -ForegroundColor Yellow
Start-Sleep -Seconds 5

$udp = $null
$sent = 0
$fail = 0
$sw = [System.Diagnostics.Stopwatch]::StartNew()
$deadline = [DateTime]::UtcNow.AddSeconds($MaxSeconds)

try {
    $udp = New-Object System.Net.Sockets.UdpClient
    $localEp = New-Object System.Net.IPEndPoint ([System.Net.IPAddress]::Parse($ExpectedIp), 0)
    $udp.Client.Bind($localEp)
    $bound = [System.Net.IPEndPoint]$udp.Client.LocalEndPoint
    if ($bound.Address.ToString() -ne $ExpectedIp) {
        throw "Refusing: UdpClient bound to $($bound.Address) != expected $ExpectedIp."
    }
    Write-Host "UdpClient bound source=$($bound.Address):$($bound.Port)"

    foreach ($port in $Ports) {
        for ($i = 0; $i -lt $PerPort; $i++) {
            if ($sent -ge $MaxDatagrams) { break }
            if ([DateTime]::UtcNow -ge $deadline) { break }
            if ($sw.Elapsed.TotalSeconds -ge $MaxSeconds) { break }

            try {
                [void]$udp.Send($Payload, $Payload.Length, $TargetHost, [int]$port)
                $sent++
            } catch {
                $fail++
                if ($fail -gt 5) {
                    throw "Abort: send failures=$fail"
                }
            }

            if ($sent -ge $MaxDatagrams) { break }
            if ([DateTime]::UtcNow -ge $deadline) { break }
            if ($sw.Elapsed.TotalSeconds -ge $MaxSeconds) { break }

            $remainMs = [int](($deadline - [DateTime]::UtcNow).TotalMilliseconds)
            if ($remainMs -le 0) { break }
            $sleepMs = [Math]::Min($DelayMs, $remainMs)
            if ($sleepMs -gt 0) {
                Start-Sleep -Milliseconds $sleepMs
            }
        }
        if ($sent -ge $MaxDatagrams) { break }
        if ([DateTime]::UtcNow -ge $deadline) { break }
        if ($sw.Elapsed.TotalSeconds -ge $MaxSeconds) { break }
    }
} finally {
    $sw.Stop()
    if ($null -ne $udp) {
        try { $udp.Close() } catch { }
        try { $udp.Dispose() } catch { }
        $udp = $null
    }
    Write-Host ''
    Write-Host '=== STOPPED / COMPLETE ===' -ForegroundColor Green
    Write-Host "BurstElapsedSec=$([math]::Round($sw.Elapsed.TotalSeconds, 2)) Sent=$sent Fail=$fail MaxDatagrams=$MaxDatagrams MaxSeconds=$MaxSeconds"
    if ($sw.Elapsed.TotalSeconds -gt ($MaxSeconds + 0.5)) {
        Write-Host "NOTE: burst elapsed exceeded MaxSeconds+0.5s (scheduler overshoot); review accounting." -ForegroundColor Yellow
    }
    if ($sent -gt $MaxDatagrams) {
        Write-Host 'ERROR: sent exceeded MaxDatagrams (should be impossible).' -ForegroundColor Red
    }
    Write-Host 'Socket disposed in finally. No persistence. Inform Pi operator to correlate the physical COMPLETE window.'
}
