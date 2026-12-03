# Prepared physical attack experiments (TrustEdge Phase 1)

## Status ladder (do not skip)

| Stage | Meaning | Current |
|-------|---------|---------|
| **Prepared** | Scripts exist under this directory | Yes |
| **Source-audited** | Independent audit + safety corrections applied | Yes (this revision) |
| **Locally validated** | `validate_local.sh` static/fixture tests on Mac (no live traffic) | Yes (pwsh parse skipped — pwsh not installed) |
| **Deployed to Pi** | Files copied to the Raspberry Pi | **No** |
| **Read-only Pi preflight passed** | `pi_preflight_and_monitor.sh` printed `PREFLIGHT_OK` on the Pi | **No** (blocker: live `evaluator_status=degraded` as of audit) |
| **Mild experiment executed** | `mild_if_http_burst.ps1` ran on the laptop | **No** |
| **Strong experiment executed** | `strong_syn_probe.ps1` ran on the laptop | **No** |

Passing an earlier stage does **not** imply a later stage. This README does not authorize any experiment.

## Authorization boundary

| Role | Value |
|------|--------|
| Lab network | `192.168.10.0/24` only |
| Source laptop | MAC `84:2a:fd:92:ae:91`, IP `192.168.10.79` on the **same** adapter; route to gateway must use that interface |
| Target gateway | `192.168.10.1` |
| Mild target | **Fixed** `192.168.10.1:8080` |
| Strong target | **Fixed** `192.168.10.1:9` (explicit ConnectionRefused only) |
| Physical enforcement | Must remain **disabled** |

## Separate approvals (required)

| Approval | Covers | Does not authorize |
|----------|--------|--------------------|
| **Observer** | Run `pi_preflight_and_monitor.sh` (read-only) | Mild or strong traffic |
| **Mild experiment** | Run `mild_if_http_burst.ps1` | Observer or strong |
| **Strong experiment** | Run `strong_syn_probe.ps1` | Observer or mild |

## Scripts

| Script | Caps | Notes |
|--------|------|-------|
| `mild_if_http_burst.ps1` | MaxSeconds 1–45, MaxRequests 1–120, DelayMs 100–5000 | Sequential HTTP only |
| `strong_syn_probe.ps1` | MaxSeconds 1–45, MaxAttempts 101–200, DelayMs 20–1000 | Sequential closed-port connects |
| `pi_preflight_and_monitor.sh` | WATCH_SECS 30–3600 (default 180) | Read-only evidence |

`VOLUME_ANOMALY` and `PORT_SCAN` are **not** scripted.

## Mild behaviour (audited)

- Resolves the adapter that has **both** ExpectedIp and ExpectedMac; verifies `Find-NetRoute` to `192.168.10.1` uses that interface/source.
- `Attempted` = `Invoke-WebRequest` was called. `ResponseReceived` requires StatusCode evidence. Transport failures are not labeled as confirmed transmissions.
- Deadline: only issue when ≥1s remains; `TimeoutSec = min(2, floor(remainingMs/1000))`. Max in-flight overshoot after deadline: **≤2s**.
- MaxSeconds excludes preflight + 5s countdown. Ctrl+C / exceptions leave no persistent resources.
- No retries, concurrency, extra targets.

## Strong behaviour (audited)

- Same adapter/IP/MAC + route verification.
- **Closed** only from explicit ConnectionRefused / WSAECONNREFUSED / 10061 / “actively refused” / “connection was refused”.
- Open, timeout, unreachable, filtered, ambiguous → **abort preflight**.
- Every `TcpClient` and async wait handle disposed on every path; classification uses a single-count flag to avoid double-counting.
- Reaching MaxAttempts **does not guarantee** `SYN_FLOOD`. Caps are not raised to force a trigger.
- Logical quarantine warning retained (LIVE=0 / no nft quarantine of the MAC).

## Pi monitor behaviour (audited)

- Digests pinned from Pi local metadata; `--pull=never`; missing image → fail closed.
- DB/WAL/SHM/state must be regular files before bind-mount (Pi deployment is WAL). Online Backup API → `/tmp` only; live mounts `:ro`.
- Enforcement: marker absent; `nft -j list set` empty; eth1 `@quarantine_mac` drop rule present. Uses `--network host --cap-add NET_ADMIN` **without** `--privileged` (verified sufficient for list on Pi Docker 26.1.5).
- `TRUSTEDGE_LIVE` absent/0; `enforcement_live` false; `enforcement_mode` must not be `live`.
- Evaluator allowlist: **`running` only**. Non-empty `fatal_reason`, unhealthy loss channel, or missing IPC counters → fail. **`PREFLIGHT_OK` never prints when unhealthy.**
- Cross-checks API ↔ SQLite ↔ state for MAC/IP/tier/trust/streaks; Normal/Bad counters API↔state; API `observation_context=physical_observation` and `observation_status` current/stale. State JSON devices do **not** carry `observation_context` (API-only).
- Watch loop re-checks LIVE, marker, evaluator health, fatal_reason, loss channel, enforcement flags — not only initial preflight.
- Credentials/tokens never printed. No auto-lift.

## Recovery

Keep enforcement disabled. **Lift requires a separate explicit operator approval** — never automate.

## Backups

Timestamped copies under `backups/<UTC>/`. `.last_backup_dir` points at the newest **pre-edit** snapshot for the latest audit pass. Prior generations are preserved.
