# Windows PowerShell Guide — Prepared Physical Scripts

## Script inventory (canonical SHAs)

| File | SHA-256 |
|------|---------|
| `mild_if_http_burst.ps1` | `73258ded960873f382d8f15ee29c5cae1bc38dcd6b01a8bc5dab3cda0836ea9c` |
| `strong_syn_probe.ps1` | `69986e32b5e8cbe4d7b77ee18159f178d5de472e0bb0ea144071813d6f85260e` |

Copies for handoff: `artifacts/final_project_demonstration_20261123/scripts/`

## Host status

- Mac agent: **no** `pwsh` / `powershell` → Windows parser validation **PENDING**.
- Local `validate_local.sh`: **VALIDATION_OK** (embedded Python, refuse-classification, monitor safety). Report: `logs/validate_local.txt`.

## On the Windows laptop (PowerShell 5.1 or 7)

### 0) Confirm identity

```powershell
Get-NetIPAddress -AddressFamily IPv4 | Where-Object IPAddress -eq '192.168.10.79'
Get-NetAdapter | Format-Table Name, MacAddress, Status, ifIndex
# Expect MAC 84-2A-FD-92-AE-91 (or colon form) on the SAME ifIndex as 192.168.10.79
Find-NetRoute -RemoteIPAddress 192.168.10.1 | Select-Object -First 1
```

### 1) Parser validation (required)

```powershell
$files = @(
  'C:\path\to\mild_if_http_burst.ps1',
  'C:\path\to\strong_syn_probe.ps1'
)
foreach ($f in $files) {
  $errs = $null
  [void][System.Management.Automation.Language.Parser]::ParseFile($f, [ref]$null, [ref]$errs)
  if ($errs) { $errs | Format-List; throw "Parse failed: $f" }
  else { Write-Host "PARSE_OK $f" }
}
Get-FileHash $files -Algorithm SHA256
```

### 2) Mild experiment only (approved for operator run after Pi preflight)

On Pi first (optional monitor):
```bash
ssh pi@rpi
# copy scripts/pi_preflight_and_monitor.sh then:
WATCH_SECS=240 bash pi_preflight_and_monitor.sh
```

On Windows:
```powershell
Set-Location C:\path\to\scripts
# Defaults: MaxSeconds=45 MaxRequests=120 DelayMs=200 — fixed target 192.168.10.1:8080
.\mild_if_http_burst.ps1
# Optional tighter burst:
# .\mild_if_http_burst.ps1 -MaxSeconds 30 -MaxRequests 80 -DelayMs 150
```

Record: Attempted / ResponseReceived / TransportFailed / ElapsedSec.

### 3) Strong SYN — DO NOT RUN until separate approval

```powershell
# ONLY after explicit approval in chat:
.\strong_syn_probe.ps1
# Defaults: MaxSeconds=30 MaxAttempts=120 DelayMs=50 — fixed target 192.168.10.1:9
# Bounds enforced: MaxAttempts 101..200, DelayMs 20..1000, MaxSeconds 1..45
```

## Safety reminders

- Scripts refuse wrong IP/MAC/route and refuse non-fixed targets.
- Strong script aborts if port 9 is Open or Unknown (fail-closed).
- Logical QUARANTINE ≠ physical block while LIVE is off.
- Do not retarget external hosts. Do not raise Max* beyond script limits.
