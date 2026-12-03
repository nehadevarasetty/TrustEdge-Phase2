# TrustEdge baseline report (read-only)

- **UTC:** 2026-11-23T12:21:00Z (task start) / refreshed ~12:25Z
- **Git branch:** `phase-a-software-release` @ `05b6b41`
- **Workspace:** `/Users/nihaarikapv/cursor/trustedge-phase2-integration`
- **Uncommitted:** many modified + untracked files (not overwritten; no commits)

## Pi / services

| Item | Value |
|------|--------|
| Management IP | `192.168.31.19` (eth0) |
| IoT LAN gateway | `192.168.10.1` (eth1) |
| Dashboard | `http://192.168.31.19:5001/phase1` |
| Evaluator PID | **1302** (active, elapsed ~4h) — **not restarted** |
| Evaluator status (state JSON) | **`degraded`** |
| `fatal_reason` | `None` |
| `ipc_failures` | **52** |
| `loss_channel_health` | `True` |
| LIVE marker | **absent** (`/var/lib/trustedge/physical-enforcement.live`) |
| API | `api_available=True`, `ready=True`, `capture_ok=True`, docker capture running |
| PostgreSQL | healthy; brief `idle in transaction` sessions observed under poll load |
| MailHog | healthy; **87** messages; latest `physical_anomaly` for `192.168.10.79` |
| SMTP env (firewall) | host=`mailhog`, port=`1025`, from/to lab.local, mail enabled |

## Physical devices (state JSON)

| MAC | IP | Tier | Trust |
|-----|-----|------|-------|
| `84:2a:fd:92:ae:91` (Windows) | `192.168.10.79` REACHABLE | **CAUTIOUS** | 0.6979 |
| `b0:95:75:88:dd:2d` | `192.168.10.120` | TRUSTED | 0.9999 |
| `e8:03:12:06:19:dd` | `192.168.10.1` (gateway) | infrastructure | — |

## Physical events sidecar

- `n=159`, `max_window_id=4934`
- Counts: `ml_anomaly_observation=125`, `hard_rule=31`, `tier_transition=3`
- **Email flood risk:** per-window `ml_anomaly_observation` notifications

## Hardware (verified)

- Model: **Raspberry Pi 5 Model B Rev 1.0**
- CPUs: 4; RAM: **4.0 Gi**
- USB NIC: ASIX AX88772B (eth1 path)

## Prepared attack scripts (SHA-256)

All match previously recorded hashes:

- mild: `73258ded…ea9c`
- strong: `69986e32…5260e`
- monitor: `56c675bb…786b`
- README: `9b15ff39…bd81`

## Windows PowerShell on this Mac

- `pwsh` / `powershell`: **not installed** — Windows validation must run on the laptop.

## Degraded evaluator (documented, not masked)

Status remains `degraded` with elevated `ipc_failures=52` and no `fatal_reason`. Capture still reports OK and observations continue (Windows still scored). **No automatic restart performed.**
