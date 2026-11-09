"""Read-only SQLite → PostgreSQL migration utility.

Never modifies the source SQLite file. Supports dry-run and idempotent import.
"""
from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

from .backup import backup_sqlite
from .db.factory import open_storage
from .db.pg_storage import PgStorage
from .storage import Storage, normalize_mac


def _ro_connect(path: str) -> sqlite3.Connection:
    return sqlite3.connect(f'file:{path}?mode=ro', uri=True)


def snapshot_source(sqlite_path: str, work_dir: str | None = None) -> str:
    """WAL-safe copy into a disposable file; source remains untouched."""
    work = Path(work_dir or tempfile.mkdtemp(prefix='te-sqlite-mig-'))
    work.mkdir(parents=True, exist_ok=True)
    dest = str(work / 'source-snapshot.sqlite')
    meta = backup_sqlite(sqlite_path, dest)
    if not meta.get('ok'):
        raise RuntimeError(f'source snapshot failed integrity: {meta}')
    return dest


def inspect_sqlite(path: str) -> dict:
    con = _ro_connect(path)
    try:
        def count(table):
            try:
                return con.execute(f'SELECT COUNT(*) FROM {table}').fetchone()[0]
            except sqlite3.OperationalError:
                return 0
        mode = con.execute("SELECT value FROM metadata WHERE key='mode'").fetchone()
        schema = con.execute("SELECT value FROM metadata WHERE key='schema_version'").fetchone()
        return {
            'path': path,
            'mode': mode[0] if mode else None,
            'schema_version': schema[0] if schema else None,
            'devices': count('devices'),
            'models': count('models'),
            'windows': count('windows'),
            'events': count('events'),
            'enforcement': count('enforcement'),
            'users': count('users'),
            'device_mac': count('device_mac'),
        }
    finally:
        con.close()


def migrate(sqlite_path: str, database_url: str, *, dry_run: bool = False,
            stop_on_error: bool = True) -> dict:
    snap = snapshot_source(sqlite_path)
    source_stats = inspect_sqlite(snap)
    mode = source_stats['mode'] or 'simulation'
    report = {
        'dry_run': dry_run,
        'source': source_stats,
        'snapshot': snap,
        'imported': {},
        'errors': [],
        'warnings': [],
        'ok': False,
    }
    if dry_run:
        report['ok'] = True
        report['message'] = 'dry-run: snapshot and source counts only; no PostgreSQL writes'
        return report

    target = open_storage(None, mode, database_url=database_url)
    if not isinstance(target, PgStorage):
        raise RuntimeError('migration target must be PostgreSQL')

    src = Storage(snap, mode)
    try:
        # Metadata
        with target.transaction():
            for key in ('mode', 'schema_version', 'schema_migrated_at',
                        'baseline_complete_at', 'learning_session_started_at'):
                val = src.get_meta(key)
                if val is not None and key != 'schema_version':
                    target.set_meta(f'sqlite_{key}', val)
            target.set_meta('migrated_from_sqlite', sqlite_path)
            target.set_meta('mode', mode)

        # Devices + models
        devices = src.devices()
        with target.transaction():
            for ip, state in devices.items():
                try:
                    if ip in target.devices():
                        # Idempotent: same device_id → update; conflicting identity → error
                        existing = target.devices()[ip]
                        src_id = state.get('device_id') or state.get('epoch')
                        dst_id = existing.get('device_id') or existing.get('epoch')
                        if src_id and dst_id and src_id != dst_id:
                            raise ValueError(
                                f'conflict at {ip}: sqlite device_id={src_id} pg={dst_id}')
                    target.save(state)
                    payload = src.model(ip)
                    if payload is not None:
                        target.save_model(ip, payload)
                except Exception as exc:  # noqa: BLE001
                    report['errors'].append({'stage': 'device', 'ip': ip, 'error': str(exc)})
                    if stop_on_error:
                        target.close()
                        src.close()
                        report['ok'] = False
                        return report

        # Windows (batch)
        with target.transaction():
            for row in src.windows(limit=10000):
                detail = {k: v for k, v in row.items() if k not in ('id', 'ip', 'timestamp')}
                target.record_window(row['ip'], **detail)

        # Events
        with target.transaction():
            for row in src.events(limit=10000):
                detail = {k: v for k, v in row.items() if k not in ('id', 'timestamp')}
                target.event(**detail)

        # Enforcement
        if hasattr(src, 'enforcement'):
            with target.transaction():
                for row in reversed(src.enforcement(limit=10000)):  # oldest first
                    target.record_enforcement(
                        action=row['action'], result=row['result'], ip=row.get('ip'),
                        desired_tier=row.get('desired_tier'),
                        applied_tier=row.get('applied_tier'),
                        rule_id=row.get('rule_id'),
                        counters=row.get('counters'),
                        detail=row.get('detail'),
                        error=row.get('error'),
                    )

        # Users → administrators
        with target.transaction():
            for user in src.list_users():
                full = src.get_user(user['username'])
                if not full:
                    continue
                if target.get_user(full['username']):
                    report['warnings'].append(
                        f"user {full['username']} already exists; left unchanged")
                    continue
                target.create_user(full['username'], full['password_hash'], full['role'])

        imported = target.counts()
        report['imported'] = imported
        report['target_diagnostics'] = {
            'schema_version': target.get_meta('schema_version'),
            'integrity': target.integrity_check(),
        }
        # Reconciliation
        mismatches = []
        for key in ('devices', 'models', 'users'):
            if source_stats.get(key, 0) != imported.get(key, -1):
                mismatches.append({
                    'field': key,
                    'sqlite': source_stats.get(key),
                    'postgresql': imported.get(key),
                })
        # Windows/events may be retention-capped on import if over limits
        for key in ('windows', 'events', 'enforcement'):
            src_n = source_stats.get(key, 0) or 0
            dst_n = imported.get(key, 0) or 0
            if dst_n < min(src_n, 10000) and key == 'windows' and src_n <= 10000 and dst_n != src_n:
                mismatches.append({'field': key, 'sqlite': src_n, 'postgresql': dst_n})
        report['mismatches'] = mismatches
        report['ok'] = not mismatches and not report['errors']
        if mismatches:
            report['warnings'].append('count mismatches present; review before cutover')
        return report
    finally:
        src.close()
        target.close()


def main(argv=None):
    parser = argparse.ArgumentParser(description='Migrate TrustEdge SQLite → PostgreSQL (read-only source)')
    parser.add_argument('--sqlite', required=True, help='path to source SQLite (never modified)')
    parser.add_argument('--database-url', default=os.environ.get('TRUSTEDGE_DATABASE_URL'),
                        help='postgresql URL (or set TRUSTEDGE_DATABASE_URL)')
    parser.add_argument('--dry-run', action='store_true')
    parser.add_argument('--continue-on-error', action='store_true')
    parser.add_argument('--report', help='write JSON report path')
    args = parser.parse_args(argv)
    if not args.dry_run and not args.database_url:
        parser.error('provide --database-url or TRUSTEDGE_DATABASE_URL (unless --dry-run)')
    # Refuse obvious live volume paths
    resolved = str(Path(args.sqlite).resolve())
    if 'lab_lab-db' in resolved and not args.dry_run:
        print('REFUSING: looks like a live Docker volume path; copy first', file=sys.stderr)
        return 2
    report = migrate(
        args.sqlite,
        args.database_url or 'postgresql+psycopg://unused/unused',
        dry_run=args.dry_run,
        stop_on_error=not args.continue_on_error,
    )
    text = json.dumps(report, indent=2, default=str)
    print(text)
    if args.report:
        Path(args.report).write_text(text)
    return 0 if report.get('ok') else 1


if __name__ == '__main__':
    raise SystemExit(main())
