# API DEGRADED — Root Cause

**Measured:** 2026-11-23T10:04Z–10:10Z on `rpi` firewall container

## What the UI meant

`phase1.html` `checkApi()` called public `GET /p1/status` every 10s.  
If `body.data.ready === false`, the sidebar showed **API DEGRADED**.

## What `/p1/status` actually returned

```json
{
  "status": "ok",
  "data": {
    "ready": false,
    "firewall_ready": false,
    "capture": {
      "running": false,
      "error": "QueuePool limit of size 3 overflow 2 reached, connection timed out, timeout 30.00 ..."
    }
  }
}
```

HTTP was **200** — the API process was reachable. The label was a **false outage signal**.

## Underlying defect

1. **SQLAlchemy QueuePool exhaustion** (`TRUSTEDGE_DB_POOL_SIZE=3`, `MAX_OVERFLOW=2` → max 5).
2. Postgres showed **5 connections stuck `idle in transaction`** holding SELECTs on `devices` / `administrators` with `ClientRead` wait — classic unclosed autobegin transactions.
3. Thread-local `PgStorage` sessions were closed without an explicit **rollback**, so checkouts could remain idle-in-transaction under load / races.
4. Concurrent dashboard polls + window flush competed for the same 5 slots → `QueuePool` timeouts.
5. `LiveCollector` recorded the pool timeout into `capture.error` and/or left capture `running=false`.
6. `phase1_compat` forced `ready=false` whenever capture had an error → UI **API DEGRADED**.
7. Secondary: `GET /status` called `ensure_seed_users()` → `user_count()` on every probe (extra pool pressure).

## Not the cause

- Physical evaluator sticky `degraded` / IPC=52 (separate subsystem; evaluator still scoring).
- MailHog.
- PostgreSQL process crash (DB stayed up; connections were leaked by the app).
- nftables / LIVE enforcement.

## Fixes implemented (code)

| File | Change |
|------|--------|
| `trustedge/db/pg_storage.py` | `release_thread()` rolls back open transactions before close; `diagnostics()` releases before nested `ping_database` |
| `trustedge/db/engine.py` | `pool_reset_on_return='rollback'` |
| `trustedge/phase1_compat.py` | Independent `api_available` / `capture_ok` / `subsystems`; skip seed on `/status`; soft `user_count` |
| `trustedge/phase1_auth.py` | `ensure_seed_users` fail-soft on storage errors |
| `trustedge/collection.py` | Transient QueuePool flush errors labelled distinctly |
| `trustedge/static/phase1.html` | API LIVE based on HTTP success; capture/firewall shown as secondary labels |
| `lab/docker-compose.physical-phase1.yml` | Bind new modules; pool defaults 5+5 |

## Deploy note

Python modules and RO file binds require **firewall container recreate** to load.  
A prior `cp` replaced bind-mount inodes so the running container still serves the old `phase1.html` until recreate remounts host files.
