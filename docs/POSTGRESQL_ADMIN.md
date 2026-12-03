# TrustEdge PostgreSQL + Administrator System

Local self-hosted operational database and administrator-only access.
**This document does not authorize production Pi cutover.** Keep the live SQLite
volume and Pi networking unchanged until a separate approval.

## Architecture

```
Administrator → Phase 1 dashboard (+ Administration page)
             → Flask /p1 REST API (JWT + session jti revocation)
             → Storage factory → PgStorage (SQLAlchemy) or SQLite Storage
             → PostgreSQL (Docker internal / local loopback only)
             → nftables via existing enforcement path
```

The browser never connects to PostgreSQL.

## Dependencies

Added in `pyproject.toml`:

- SQLAlchemy 2.x
- Alembic
- psycopg 3 (`psycopg[binary]`)
- argon2-cffi

Install: `pip install -e .` (or use the project `.venv`).

## Local PostgreSQL (development)

Example Homebrew PostgreSQL 16:

```bash
brew services start postgresql@16
createuser -P trustedge   # use a strong password locally
createdb -O trustedge trustedge
createdb -O trustedge trustedge_test
export TRUSTEDGE_DATABASE_URL='postgresql+psycopg://trustedge:PASSWORD@127.0.0.1:5432/trustedge'
```

Apply schema (preferred for shared DBs):

```bash
export TRUSTEDGE_DATABASE_URL='postgresql+psycopg://…'
alembic upgrade head
```

`PgStorage` also calls `create_all` as a safety net for disposable local DBs.

## Docker Compose (lab overlay)

Existing `lab/docker-compose.yml` is unchanged as the default (SQLite `lab-db` volume).

Optional PostgreSQL:

```bash
cp lab/.env.example lab/.env   # fill secrets
docker compose -f lab/docker-compose.yml -f lab/docker-compose.postgres.yml up -d --build
```

- Image: `postgres:16-bookworm` (ARM64-compatible).
- Volume: `lab-pg-data` (persistent).
- **No host port publish** — Postgres is only on the lab LAN (`172.20.0.20`).
- Firewall waits for Postgres health before start.
- SQLite path on `lab-db` remains mounted as a migration/recovery source.

## Administrator bootstrap

No default production password. Create the first admin explicitly:

```bash
# SQLite
TRUSTEDGE_BOOTSTRAP_ADMIN_PASSWORD='YourStrongPass1' \
  python -m trustedge.bootstrap_admin --mode simulation --database /path/to.sqlite

# PostgreSQL
TRUSTEDGE_DATABASE_URL='postgresql+psycopg://…' \
TRUSTEDGE_BOOTSTRAP_ADMIN_PASSWORD='YourStrongPass1' \
  python -m trustedge.bootstrap_admin --mode simulation
```

Or interactive TTY (password not echoed). Duplicate bootstrap is refused.

Lab may still seed via `TRUSTEDGE_ADMIN_PASSWORD` when the users table is empty
(`ensure_seed_users`). Prefer bootstrap for production-bound environments.

## Authentication design

- Argon2id password hashing (legacy PBKDF2 hashes still verify; rehashed on login when policy allows).
- JWT (HMAC-SHA256) with embedded `jti`.
- Sessions persisted; logout / password change / revoke-all invalidate `jti`.
- Login rate limiting (failed attempts window).
- Protected `/p1/*` routes enforce auth independently of the UI.
- Unauthenticated visitors see the login overlay; device/security data is not loaded without a token.

## Administration dashboard

Sidebar **Administration** (authenticated users):

- Gateway / database / firewall health from live diagnostics
- Device tier counts
- Password change
- Session revoke-all
- Administrative audit history

## SQLite → PostgreSQL migration

**Never migrate the live Pi volume in place.** Always copy first.

```bash
# Dry-run (snapshot + counts only; source untouched)
python -m trustedge.migrate_sqlite_to_pg \
  --sqlite /path/to/copy.sqlite --dry-run --report /tmp/mig-dry.json

# Import into a disposable PostgreSQL database
python -m trustedge.migrate_sqlite_to_pg \
  --sqlite /path/to/copy.sqlite \
  --database-url "$TRUSTEDGE_DATABASE_URL" \
  --report /tmp/mig-report.json
```

The utility:

1. WAL-safe snapshot of the source (read-only open).
2. Imports devices, models, windows, events, enforcement, users.
3. Is safe to re-run (identity conflicts abort rather than overwrite).
4. Emits a reconciliation report (`ok`, counts, mismatches, errors).

Refuse paths containing `lab_lab-db` for non-dry-run imports.

## Backup / restore

SQLite (existing):

```python
from trustedge.backup import backup_sqlite, restore_into
backup_sqlite('/path/source.sqlite', '/path/backup.sqlite')
```

PostgreSQL:

```python
from trustedge.backup import backup_postgresql, restore_postgresql
backup_postgresql(os.environ['TRUSTEDGE_DATABASE_URL'], '/path/te.dump')
# restore only into non-production DBs; lab compose host requires TRUSTEDGE_ALLOW_PG_RESTORE=1
```

CLI equivalent: `pg_dump` / `pg_restore` or `psql`.

## Resource limits (Raspberry Pi 5)

- SQLAlchemy pool size default 3, max overflow 2 (env override).
- Compose Postgres: `max_connections=40`, `shared_buffers=128MB`, memory limit 512M.
- Pagination on windows/events/enforcement/admin audit.
- Retention constants unchanged from SQLite Storage.

## Production cutover (NOT performed by this work)

1. Approve cutover separately.
2. Full SQLite backup of the live DB (copy off-box).
3. Stand up Postgres volume; run Alembic.
4. Migrate from the **copy**; reconcile counts.
5. Point gateway at `TRUSTEDGE_DATABASE_URL`; keep SQLite as rollback.
6. Verify auth bootstrap, enforcement triad, dashboard login.
7. Only then retire SQLite as operational store.

## Explicit non-actions for this implementation

- Live Pi database was not migrated.
- `lab_lab-db` was not deleted or recreated.
- No `docker compose down -v`.
- No GitHub push.
- No host networking / nftables flush / Tailscale changes.
