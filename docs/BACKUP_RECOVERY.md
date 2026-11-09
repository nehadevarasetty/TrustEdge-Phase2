# TrustEdge backup and recovery

Local-only procedure for consistent SQLite (and optional PostgreSQL) backups.
Never run restore against the live Docker volume during testing.
See also `docs/POSTGRESQL_ADMIN.md` for the PostgreSQL operational path.

## Principles

- Use the SQLite online backup API (WAL-safe). Do not copy `-wal`/`-shm` by hand while writers are active.
- Validate every backup with `PRAGMA integrity_check` and row counts.
- Restore only into a **separate** destination path. Helpers refuse live volume markers and self-overwrite.
- Production volume `lab_lab-db` must not be deleted, recreated, or overwritten by recovery drills.

## Backup (Python)

```python
from trustedge.backup import backup_sqlite, validate_sqlite

meta = backup_sqlite('/path/to/lab.sqlite', '/tmp/lab-backup.sqlite')
assert meta['ok'] and meta['integrity'] == 'ok'
print(meta['counts'])
```

## Validate an existing copy

```python
from trustedge.backup import validate_sqlite

print(validate_sqlite('/tmp/lab-backup.sqlite'))
```

## Restore into a separate test database

```python
from trustedge.backup import restore_into

meta = restore_into(
    '/tmp/lab-backup.sqlite',
    '/tmp/lab-restore-test.sqlite',
    expected_mode='simulation',  # or 'live'
)
assert meta['ok']
```

`restore_into` refuses:

- destination == source
- paths containing `/var/lib/docker/volumes/lab_lab-db/`
- paths containing `/var/lib/trustedge/lab.sqlite`

## CLI-friendly shell (optional)

With the gateway stopped or using a copied file:

```bash
python - <<'PY'
from trustedge.backup import backup_sqlite
print(backup_sqlite('lab.sqlite', 'lab-backup.sqlite'))
PY
```

## After restore verification

1. Confirm `integrity == ok`.
2. Compare `counts` for devices, models, windows, events, enforcement against the backup metadata.
3. Open with `Storage(path, mode)` matching the recorded mode and inspect a known device IP.
4. Only then consider promoting a validated copy — never by overwriting the live volume in place during drills.

## PostgreSQL backup / restore

```python
import os
from trustedge.backup import backup_postgresql, restore_postgresql

meta = backup_postgresql(os.environ['TRUSTEDGE_DATABASE_URL'], '/tmp/te.dump')
assert meta['ok']
# Restore only into disposable DBs. Lab compose postgres requires:
#   TRUSTEDGE_ALLOW_PG_RESTORE=1
```

Equivalent CLI: `pg_dump` / `pg_restore` (custom format) or `psql -f` (plain SQL).
Never point restore at the live Pi database without an explicit cutover approval.

## Retention note

Application pruning prefers high-volume `window` / `policy_applied` events before security history.
Backups remain the durable recovery path for operator mistakes.
