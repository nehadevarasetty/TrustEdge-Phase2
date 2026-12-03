# Windows Operator Guide — Consolidated Experiment Package

## Copy these files to the laptop

From `artifacts/trustedge_final_completion_20261123/scripts/`:
- `mild_if_http_burst.ps1`
- `strong_syn_probe.ps1` (approval-gated)
- Optional: keep hashes from `evidence/script_sha256.txt`

## 0) Parser check (PowerShell 5.1 or 7)

```powershell
Get-FileHash .\mild_if_http_burst.ps1 -Algorithm SHA256
# expect 73258DED960873F382D8F15EE29C5CAE1BC38DCD6B01A8BC5DAB3CDA0836EA9C
[ScriptBlock]::Create((Get-Content -Raw .\mild_if_http_burst.ps1)) | Out-Null
Write-Host "mild parse OK"
```

## 1) Pi preflight (from Mac/Pi)

```bash
ssh pi@rpi 'bash /path/or/run lab/scripts/prepared_physical_attacks/pi_preflight_and_monitor.sh'
# Or manually: status api_available; evaluator active; nft empty; LIVE unset; neigh REACHABLE
```

## 2) Mild experiment (authorized)

```powershell
cd <folder-with-script>
powershell -NoProfile -ExecutionPolicy Bypass -File .\mild_if_http_burst.ps1
# defaults: 45s / 120 requests / 200ms delay → http://192.168.10.1:8080/
```

Refuse if IP/MAC/route mismatch. Paste full stdout to the project chat.

## 3) Strong SYN — ONLY after separate explicit approval

```powershell
Get-FileHash .\strong_syn_probe.ps1 -Algorithm SHA256
# expect 69986E32B5E8CBE4D7B77EE18159F178D5DE472E0BB0EA144071813D6F85260E
powershell -NoProfile -ExecutionPolicy Bypass -File .\strong_syn_probe.ps1
```

Stop after the run. Do not lift quarantine. Do not enable LIVE.
