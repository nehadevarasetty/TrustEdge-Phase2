# PREPARED — NOT EXECUTED

Physical Windows laptop attack-like **preparation** scripts for TrustEdge Phase 1 (A–F safety corrections applied).

**Status:** prepared and hardened only. Nothing in this directory has been executed against the live laptop or Pi as part of preparation. Each experiment requires **separate, explicit operator approval** before any run.

## Authorization boundary

| Role | Value |
|------|--------|
| Lab network | `192.168.10.0/24` only |
| Source laptop | MAC `84:2a:fd:92:ae:91`, IP `192.168.10.79` (fixed in scripts) |
| Target gateway | `192.168.10.1` (MAC `e8:03:12:06:19:dd`) |
| Mild target | **Fixed** `192.168.10.1:8080` |
| Strong target | **Fixed** `192.168.10.1:9` (must be closed — explicit ConnectionRefused only) |
| Physical enforcement | Must remain **disabled** (`TRUSTEDGE_LIVE` absent/0, marker absent, `enforcement_live=false`, empty `quarantine_mac`) |

## Separate approvals (required)

| Approval | Covers | Must not substitute for |
|----------|--------|-------------------------|
| **Observer** | Run `pi_preflight_and_monitor.sh` (read-only) | Mild or strong traffic |
| **Mild experiment** | Run `mild_if_http_burst.ps1` | Observer or strong |
| **Strong experiment** | Run `strong_syn_probe.ps1` | Observer or mild |

Do not start a Windows script without a prior `PREFLIGHT_OK` from an approved observer run. Do not treat observer approval as experiment approval.

## Scripts

| Script | Status | Intent |
|--------|--------|--------|
| `mild_if_http_burst.ps1` | PREPARED — NOT EXECUTED | Soft IsolationForest feature shift via sequential HTTP GETs |
| `strong_syn_probe.ps1` | PREPARED — NOT EXECUTED | Bounded closed-port connects aimed at hard rule `SYN_FLOOD` |
| `pi_preflight_and_monitor.sh` | PREPARED — NOT EXECUTED | Read-only Pi evidence / watch |

`VOLUME_ANOMALY` (>5000 pkts/60s) and `PORT_SCAN` (entropy >3.5) are **not** scripted — unsafe or scan-like for this lab.

## Mild experiment — corrected behaviour

- Fixed gateway `192.168.10.1:8080`; fixed laptop IP/MAC checks; sequential only; Ctrl+C safe.
- `$sent` increments **only** when a request is actually issued.
- Requests skipped because the deadline expired are **not** counted.
- `TimeoutSec` is chosen from remaining whole seconds (`floor(remainingMs/1000)`, capped at 2). If less than 1s remains, the loop **stops** instead of issuing a request that could overrun the deadline.
- **Timing limitation:** `MaxSeconds` bounds the **experiment loop only** (after the 5s countdown). Preflight HTTP probe and the countdown are outside `MaxSeconds`. A request started with 1–2s remaining may still complete at its timeout boundary (bounded overshoot ≤ configured `TimeoutSec`, never unbounded).

IsolationForest score **≥ 0.70 is not guaranteed**. Soft Bad windows do not by themselves force QUARANTINE under frozen policy.

## Strong SYN experiment — corrected behaviour

- Fixed host `192.168.10.1`, port **9**, fixed laptop identity; attempt/duration caps; sequential only.
- **Closed** is established only by explicit Windows connection-refused / `WSAECONNREFUSED` / `SocketError.ConnectionRefused` (10061) / “actively refused” / “connection was refused”.
- Generic “No connection could be made” (without refused semantics), timeouts, unreachable routes, filtered paths, and other ambiguous errors are **Unknown**.
- **Unknown aborts preflight** (as does Open).
- Explicit warning: logical quarantine may follow a successful hard-rule fire while physical enforcement stays disabled.

### Logical quarantine consequences

If `SYN_FLOOD` fires, the evaluator may set **logical** `desired_tier=QUARANTINE` and `trust=0.1` even while **physical enforcement remains disabled** (LIVE=0, no nft element for the laptop MAC). Connectivity is expected to continue; dashboard/API/SQLite will show quarantine until an **explicit operator lift**. Never automate recovery.

## Physical enforcement (must remain disabled)

- Do **not** set `TRUSTEDGE_LIVE=1`.
- Do **not** create `/var/lib/trustedge/physical-enforcement.live`.
- Do **not** add MACs to `inet trustedge quarantine_mac` or modify nftables for these tests.
- The Pi monitor **fails closed** if the marker exists, the set is non-empty, the eth1 `@quarantine_mac` drop rule cannot be verified, or nft state cannot be read.

## Pi monitor — corrected behaviour

- Images pinned by local digests (`alpine`, `python:3.11-slim`, `nicolaka/netshoot`); always `--pull=never`; missing image → abort (never pull).
- Live DB / WAL / SHM / state JSON must exist as **regular files** before bind-mount (blocks Docker directory placeholders). All live mounts read-only; snapshots only under the script’s `/tmp` files via SQLite Online Backup API.
- Evaluator health allowlist: **`running` only** (source enum: `starting|running|degraded|unavailable`). Degraded / failed / stopped / unknown / starting / unavailable → fail; non-empty `fatal_reason` → fail; missing/unhealthy loss-channel or missing IPC counters → fail. **`PREFLIGHT_OK` is never printed when the evaluator is unhealthy.**
- Read-only enforcement checks: marker absent; `nft -j list set inet trustedge quarantine_mac` empty; forward rule `iifname "eth1" ether saddr @quarantine_mac … drop` present. No nft add/flush/delete.
- Cross-compares API, SQLite snapshot, and state JSON for MAC, IP, tier, trust, Normal/Bad counters (API↔state), streaks, and `physical_observation` context. Missing required fields or material mismatches → `PREFLIGHT_FAIL`.
- Retains Docker/physical isolation checks. Does not print credentials or tokens.

### Exact preflight failure conditions (summary)

`PREFLIGHT_FAIL` (no `PREFLIGHT_OK`) when any of:

1. Required Docker image missing locally  
2. Live SQLite / WAL / SHM / state not regular files  
3. Enforcement marker present  
4. nft set list/table list fails, set non-empty, or eth1 quarantine drop rule missing  
5. `TRUSTEDGE_LIVE` set to a non-zero value  
6. SQLite snapshot / state / API / MAC missing  
7. `evaluator_status` ∉ `{running}`  
8. `fatal_reason` non-empty  
9. `ipc_failure_counters.ipc_failures` missing/malformed or `loss_channel_health` not true  
10. `enforcement_live` true  
11. MAC/IP/tier/trust/streak/counter/observation_context mismatch or missing required field  
12. Docker/physical isolation violation  

## Recovery

1. Keep physical enforcement disabled (LIVE=0, no marker, empty set).  
2. Inspect triggering window evidence.  
3. **Recovery requires a separate explicit operator lift** (`POST /p1/devices/192.168.10.79/lift-quarantine`). **Never automate it.**  
4. Do not reset historical windows, cumulative Normal/Bad counters, models, or fabricate trust.

## Remaining limitations

- Mild: `MaxSeconds` excludes preflight + 5s countdown; whole-second HTTP timeouts can end up to ~`TimeoutSec` after the deadline for an in-flight request.  
- Mild: IF score ≥ 0.70 not guaranteed.  
- Strong: background TCP in the same 60s window can prevent `SYN_FLOOD`; closed-port check needs a true RST/refused path (filtered port → Unknown → abort).  
- Monitor: nft verification needs a local pinned `netshoot` image and privileged host-net read; `pi` has no passwordless host `nft`.  
- Monitor: cumulative `ipc_failures` is reported but does not alone fail when status is `running` and loss channel is healthy.  
- Prepared scripts are source-only until separately approved; this README does not authorize execution.

## Backups

Pre-correction copies live under `lab/scripts/prepared_physical_attacks/backups/<UTC-timestamp>/` (preserve prior backups; latest A–F pre-edit backup is timestamped at correction time).
