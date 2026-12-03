# PowerShell Validation
**Status:** Statically validated · Mac parser SKIPPED · Windows PENDING

## Hashes (SHA-256)

```
73258ded960873f382d8f15ee29c5cae1bc38dcd6b01a8bc5dab3cda0836ea9c  mild_if_http_burst.ps1
69986e32b5e8cbe4d7b77ee18159f178d5de472e0bb0ea144071813d6f85260e  strong_syn_probe.ps1
56c675bbd2fb05bd5d90e53e64eadd3cb871a8019e13facd38998cc55dc0786b  pi_preflight_and_monitor.sh
```

## Caps (re-inspected from source)

### mild_if_http_burst.ps1
- Target: `192.168.10.1:8080` fixed
- Identity: IP `192.168.10.79` + MAC `84:2a:fd:92:ae:91` same ifIndex + route
- MaxSeconds 1–45 (default 45); MaxRequests 1–120; DelayMs 100–5000
- Sequential only; response vs transport accounting; ≤2s timeout overshoot

### strong_syn_probe.ps1
- Target: `192.168.10.1:9` fixed; MaxSeconds ≤45 (default 30); MaxAttempts 101–200; DelayMs 20–1000
- Explicit connection-refused only; AsyncWaitHandle disposal; fail-closed preflight

## validate_local.sh

**VALIDATION_OK** — bash -n, safety contracts, embedded Python compile, refused classification tests.  
**SKIP:** `pwsh` not installed on Mac — run parser check on Windows per operator guide.
