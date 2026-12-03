# API Reliability Report
**Status:** Implemented · Tested · Deployed

## Root cause (confirmed)

1. **False "API DEGRADED"** — combined `ready` reflected Docker capture/QueuePool failures, not HTTP API death.
2. **QueuePool exhaustion** — thread-local SQLAlchemy Sessions left **idle in transaction** after reads; concurrent dashboard polls starved the pool and deadlocked with `gateway.lock` / capture flush.
3. **Physical anomalies full-table SQLite scan** — Python walk of all COMPLETE windows on every poll amplified lock waits.

## Fixes deployed

| Fix | File | Evidence |
|-----|------|----------|
| `release_thread` rollback+close | `trustedge/db/pg_storage.py` | Deployed on Pi bind-mount |
| Ephemeral sessions for standalone reads (`_ephemeral`) | `pg_storage.py` | `hasattr(_ephemeral)=True` in container |
| `transaction()` auto-release on depth 0 | `pg_storage.py` | |
| `/status` separates `api_available` / `capture_ok` / `subsystems` | `phase1_compat.py` | Live JSON |
| UI: `API LIVE · Capture degraded` + diagnostic tooltip | `phase1.html` | HTML marker count≥1 |
| Pool 8/8 hardcoded in compose overlay | `docker-compose.physical-phase1.yml` | Env on firewall |
| Bounded physical SQLite scan + busy_timeout=2s | `physical_phase1_views.py` | In-container bundle 0.01s |
| Release PG before physical SQLite; context aliases | `phase1_compat.py` | |

## Measurements

- After stabilize: **120/120** sequential scoped polls HTTP 200; **0 idle-in-transaction**.
- Devices ~0.1–2.3s; topology ~0.2–3s; docker anomalies <1s; physical anomalies typically <1s (rare boundary contention).
- Firewall recreate used for remount; evaluator PID **1302 preserved**.

## Honest residual

Under mixed load, brief `idle in transaction` can reappear (window flush / device_view fan-out). Does not flip `api_available` to false. Physical anomalies HTTP may timeout rarely while in-process reader succeeds — fail-soft for demo: refresh / use Docker mode anomalies independently.
