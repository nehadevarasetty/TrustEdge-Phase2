# TrustEdge PostgreSQL + Admin System — Delivery Report

Local implementation complete. **Not production-cutover-ready** until a separate Pi approval.

## 1. Final architecture

Administrator → Phase 1 dashboard (Administration page) → Flask `/p1` API
→ auth (Argon2id + JWT `jti`) → `open_storage()` → `PgStorage` or SQLite `Storage`
→ PostgreSQL (internal Docker / loopback) → existing nftables enforcement path.

## 2. Schema / relationships

Tables: `te_metadata`, `devices`, `device_mac`, `device_models`, `feature_windows`,
`detection_events`, `trust_history`, `security_alerts`, `enforcement_events`,
`system_health`, `administrators`, `authentication_sessions`,
`administrative_audit_logs`, `login_attempts`, `backup_records`.
Alembic revision `20261109_0001`. Device IP PK; unique `device_id` and MAC index;
FK cascades from devices to models/windows/mac.

## 3. Files created / modified

**Created:** `trustedge/db/*`, `admin_auth.py`, `bootstrap_admin.py`,
`migrate_sqlite_to_pg.py`, `alembic.ini`, `alembic/**`, `lab/docker-compose.postgres.yml`,
`lab/.env.example`, `.env.example`, `tests/test_postgresql_admin.py`,
`docs/POSTGRESQL_ADMIN.md`, this report.

**Modified:** `__main__.py`, `phase1_compat.py`, `phase1_auth.py`, `storage.py` (schema v4),
`backup.py`, `static/phase1.html`, `lab/firewall/entrypoint.sh`, `pyproject.toml`,
`docs/BACKUP_RECOVERY.md`, `README.md`, `START_HERE.md`.

**Unchanged ML:** `detection.py`, `simulation.py`, `trust.py`
(SHA-256: `01fa5d2f…`, `41c82572…`, `dce7ee46…`).

## 4. Dependencies

SQLAlchemy≥2.0,<2.1 · Alembic≥1.13 · psycopg[binary]≥3.1 · argon2-cffi≥23

## 5. PostgreSQL configuration

Env: `TRUSTEDGE_DATABASE_URL`, pool size/overflow/timeout.
Compose overlay: `postgres:16-bookworm`, volume `lab-pg-data`, no host port,
Pi-oriented memory settings, healthcheck, firewall `depends_on`.

## 6. Admin auth

CLI bootstrap (`python -m trustedge.bootstrap_admin`); Argon2id; session `jti`
revocation; login rate limit; password change revokes sessions; no public registration;
no hardcoded production password.

## 7. Admin dashboard

Administration page: health overview, password change, revoke sessions, audit table.
Login overlay gates the UI; APIs enforce auth independently.

## 8. API inventory (additions under `/p1`)

| Method | Path | Notes |
|--------|------|-------|
| POST | `/auth/login` | rate-limited |
| POST | `/auth/logout` | revokes jti |
| POST | `/auth/refresh` | new jti |
| GET | `/auth/session` | authenticated probe |
| GET | `/admin/overview` | gateway/db/firewall/tiers |
| GET | `/admin/profile` | sessions |
| POST | `/admin/password` | own password |
| POST | `/admin/sessions/revoke-all` | admin |
| GET | `/admin/audit` | admin |
| GET | `/admin/trust-history` | paginated |

Existing `/p1/devices`, events, enforcement, diagnostics, users preserved.

## 9. SQLite → PG migration

`python -m trustedge.migrate_sqlite_to_pg --sqlite COPY --dry-run`
then `--database-url … --report report.json`. Source read-only; WAL snapshot;
idempotent; identity conflicts abort.

## 10. Reconciliation

Report fields: source counts, imported counts, mismatches, errors, integrity.
Tests cover dry-run, full import, re-run, conflict stop.

## 11. Backup / recovery

SQLite: `backup_sqlite` / `restore_into` (refuse live markers).
PostgreSQL: `backup_postgresql` / `restore_postgresql` (`pg_dump`/`pg_restore`).

## 12. Docker Compose

Default lab unchanged (SQLite `lab-db`). Overlay:
`-f lab/docker-compose.yml -f lab/docker-compose.postgres.yml`.
Validated with `docker compose … config` (requires env secrets).

## 13. Security review (local)

- Parameterized SQLAlchemy / no raw SQL from clients.
- Auth on protected routes; jti revocation checked per request.
- Passwords Argon2id; hashes never returned by API.
- Secrets via env; `.env.example` placeholders only.
- Postgres not published to host in overlay.
- Backup metadata redacts credentials.
- XSS: admin overview escapes text nodes.
- Remaining: CSRF N/A for Bearer tokens; cookie auth not used.

## 14. Tests

```bash
.venv/bin/python -m unittest discover -s tests -v
# with local PG:
TRUSTEDGE_TEST_DATABASE_URL='postgresql+psycopg://trustedge:…@127.0.0.1:5432/trustedge_test' \
  .venv/bin/python -m unittest discover -s tests -v
```

Result (this machine): **135 ran, OK, skipped=2**
(`test_nft_linux` — requires Linux root/nft/`TRUSTEDGE_NFT_TESTS=1`).

## 15. ARM64

`postgres:16-bookworm` multi-arch (amd64/arm64). App image remains
`python:3.11-slim` lab Dockerfile. Compose resource limits set for Pi 5 memory.

## 16. Pi 5 resources

Pool 3+2; Postgres `max_connections=40`, `shared_buffers=128MB`, container mem 512M;
bounded history queries; retention caps unchanged.

## 17. Remaining limitations

- Production Pi still on SQLite until approved cutover.
- Docker Desktop may be unavailable on macOS for full compose bring-up drills.
- Nested `create_user` transactions commit immediately (safe; not a nested SAVEPOINT).
- Occasional psycopg ResourceWarning on abrupt GC in tests (connections closed via `close()`).
- Viewer/operator roles exist for Phase 1 compatibility; initial requirement is admin-first.

## 18. Production cutover procedure (not executed)

1. Separate written approval.
2. Offline SQLite backup of live DB.
3. Create PG volume + Alembic upgrade.
4. Migrate from **copy**; reconcile report `ok`.
5. Bootstrap/verify admin; dual-run validation.
6. Point gateway at `TRUSTEDGE_DATABASE_URL`; keep SQLite rollback.
7. Only then retire SQLite as operational store.

## 19. Confirmation

- Live Pi database / networking / nftables: **not modified**.
- `lab_lab-db` volume: **not deleted or recreated**.
- GitHub: **not pushed**.
- SQLite source DBs used in migration tests: disposable copies only.
