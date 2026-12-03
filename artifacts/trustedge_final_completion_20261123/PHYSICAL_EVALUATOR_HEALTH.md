# Physical Evaluator Health
**Status:** Diagnosed · Evidence captured · Not manually greenwashed

## Current (2026-11-23 ~10:33Z)

| Field | Value |
|-------|-------|
| Service | active / running |
| PID | **1302** (unchanged; no recovery restart) |
| `evaluator_status` | `degraded` (**sticky historical**) |
| `fatal_reason` | `null` |
| `ipc_failures` | **52** (cumulative; not zeroed) |
| `loss_channel_health` | `true` |
| Sequence | advancing (`last_seq`≈287192, watermark≈287168) |
| SQLite windows | 2435 |
| Trust history | 354 |
| Fresh COMPLETE | yes (laptop + router @ epoch ~1795429980) |

## Devices

| MAC | Role | Tier | Trust |
|-----|------|------|------:|
| `84:2a:fd:92:ae:91` | Windows laptop | TRUSTED | ~0.995 |
| `b0:95:75:88:dd:2d` | Wi-Fi router | TRUSTED | ~0.9984 |
| `e8:03:12:06:19:dd` | IoT gateway | INFRASTRUCTURE | — |

Neigh: `192.168.10.79 lladdr 84:2a:fd:92:ae:91 REACHABLE`.

## Interpretation

**Operational observation health: GOOD.**  
**Historical degradation label: PRESENT (sticky).**  

Do not equate sticky `degraded` with “evaluator down.” Fresh COMPLETE windows + trust_history growth + null fatal_reason prove the pipeline is live. Counters were **not** reset; process was **not** restarted solely to clear the label.

## Experiment readiness

**GO for mild** from Windows once script identity/preflight pass, provided API `api_available=true` and no LIVE/enforcement markers (currently clear).
