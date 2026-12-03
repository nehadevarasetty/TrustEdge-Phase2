# PowerShell Script Validation

## Static / local (executed)

`bash lab/scripts/prepared_physical_attacks/validate_local.sh` → **VALIDATION_OK**  
Log: `logs/validate_local.txt`

Covered:
- Monitor never sets LIVE / never lifts
- Embedded Python blocks compile
- ConnectionRefused vs Unknown classification cases
- Monitor fixture fail-closed health contracts
- Image digest references present
- Script hashes printed

## Source inspection (mild)

- Fixed target `192.168.10.1:8080`
- Identity: ExpectedIp + ExpectedMac same InterfaceIndex; route must match
- MaxSeconds 1..45, MaxRequests 1..120, DelayMs 100..5000
- Attempt vs ResponseReceived vs TransportFailed accounting
- TimeoutSec capped ≤2s after deadline

## Source inspection (strong)

- Fixed target `192.168.10.1:9`
- TcpClient + AsyncWaitHandle disposed on every path (`Dispose-TcpAttempt`)
- Only explicit refused ⇒ Closed; Open/Unknown abort preflight
- MaxAttempts 101..200, DelayMs 20..1000, MaxSeconds 1..45

## Windows parser / adapter identity — PENDING

No PowerShell on Mac agent; no SSH to laptop. Operator must run parser + `Get-FileHash` per `WINDOWS_POWERSHELL_GUIDE.md`.

**Do not claim Windows ParseFile succeeded from this agent.**
