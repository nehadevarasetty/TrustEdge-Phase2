# Angry IP Scanner — authorized single-host settings

**Do not** scan `192.168.10.0/24` or any IP range.

## Required configuration

| Setting | Value |
|---------|--------|
| Feeder | IP Range |
| Start IP | `192.168.10.1` |
| End IP | `192.168.10.1` (same — single host only) |
| Ports (Tools → Preferences → Ports) | `20-69` only |
| Threads | ≤ 20 |
| Pinging | optional; prefer off if it adds noise |
| Fetchers | IP + Ports only (disable version/HTTP/etc.) |

## CLI equivalent (if `ipscan` on PATH)

```bat
ipscan -s -q -p 20-69 -f:range 192.168.10.1 192.168.10.1 -o %TEMP%\te_angry_single.txt
```

Run **after** Stage 1 Nmap has been verified on the Pi, not before.

## Stop conditions

Stop immediately if Pi SSH (`192.168.31.19`), DNS, or other IoT devices become unreachable.
