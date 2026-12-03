"""Read-only SQLite → PostgreSQL migration utility.

Never modifies the source SQLite file. Uses uncapped SQL extraction (never
dashboard API getters) and idempotent import keys so re-runs do not duplicate
history. Interrupted imports can resume by skipping already-recorded keys.
"""
from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import func, select, text
from sqlalchemy.exc import IntegrityError

from .backup import backup_sqlite
from .db.factory import open_storage
from .db.models import (
    Administrator,
    DetectionEvent,
    Device,
    DeviceMac,
    DeviceModel,
    EnforcementEvent,
    FeatureWindow,
    MigrationImportKey,
    SecurityAlert,
    TrustHistory,
)
from .db.pg_storage import PgStorage
from .storage import normalize_mac

PAGE = 2000


def _ro_connect(path: str) -> sqlite3.Connection:
    con = sqlite3.connect(f'file:{path}?mode=ro', uri=True)
    con.row_factory = sqlite3.Row
    return con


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
        # Derived side-tables (populated on PG from events during import)
        trust_hist = 0
        security_alerts = 0
        try:
            for (detail,) in con.execute('SELECT detail FROM events'):
                try:
                    d = json.loads(detail)
                except (TypeError, json.JSONDecodeError):
                    continue
                action = d.get('action')
                if action == 'tier_changed':
                    trust_hist += 1
                if action in ('enforcement_failed', 'detection_failed', 'attack_simulation_started'):
                    security_alerts += 1
        except sqlite3.OperationalError:
            pass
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
            'trust_history_expected': trust_hist,
            'security_alerts_expected': security_alerts,
        }
    finally:
        con.close()


def _parse_ts(value) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    text_v = str(value).strip().replace('T', ' ')
    for fmt in ('%Y-%m-%d %H:%M:%S.%f', '%Y-%m-%d %H:%M:%S'):
        try:
            return datetime.strptime(text_v[:26], fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _key_exists(session, entity: str, source_id: str) -> bool:
    return session.get(MigrationImportKey, {'entity': entity, 'source_id': source_id}) is not None


def _remember(session, entity: str, source_id: str, dest_id: int | None = None):
    session.merge(MigrationImportKey(
        entity=entity, source_id=str(source_id), dest_id=dest_id,
        imported_at=datetime.now(timezone.utc)))


def _iter_sqlite(con: sqlite3.Connection, sql: str, params=(), page: int = PAGE):
    offset = 0
    while True:
        rows = con.execute(f'{sql} LIMIT ? OFFSET ?', (*params, page, offset)).fetchall()
        if not rows:
            break
        for row in rows:
            yield row
        if len(rows) < page:
            break
        offset += page


def _pg_counts(target: PgStorage) -> dict:
    s = target._s()
    return {
        'devices': s.execute(select(func.count()).select_from(Device)).scalar() or 0,
        'models': s.execute(select(func.count()).select_from(DeviceModel)).scalar() or 0,
        'windows': s.execute(select(func.count()).select_from(FeatureWindow)).scalar() or 0,
        'events': s.execute(select(func.count()).select_from(DetectionEvent)).scalar() or 0,
        'enforcement': s.execute(select(func.count()).select_from(EnforcementEvent)).scalar() or 0,
        'users': s.execute(select(func.count()).select_from(Administrator)).scalar() or 0,
        'device_mac': s.execute(select(func.count()).select_from(DeviceMac)).scalar() or 0,
        'trust_history': s.execute(select(func.count()).select_from(TrustHistory)).scalar() or 0,
        'security_alerts': s.execute(select(func.count()).select_from(SecurityAlert)).scalar() or 0,
        'migration_keys': s.execute(select(func.count()).select_from(MigrationImportKey)).scalar() or 0,
    }


def _import_key_count(session, entity: str) -> int:
    return session.execute(
        select(func.count()).select_from(MigrationImportKey).where(
            MigrationImportKey.entity == entity)
    ).scalar() or 0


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
        'skipped_existing': {},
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

    # Ensure migration_import_keys exists even if create_all was run before the model existed.
    from .db.models import Base
    Base.metadata.create_all(target.engine, tables=[MigrationImportKey.__table__])

    con = _ro_connect(snap)
    skipped = {
        'devices': 0, 'models': 0, 'windows': 0, 'events': 0,
        'enforcement': 0, 'users': 0, 'device_mac': 0,
        'trust_history': 0, 'security_alerts': 0,
    }
    try:
        with target.transaction():
            for key in ('mode', 'schema_migrated_at', 'baseline_complete_at',
                        'learning_session_started_at'):
                row = con.execute(
                    "SELECT value FROM metadata WHERE key=?", (key,)).fetchone()
                if row and row[0] is not None:
                    target.set_meta(f'sqlite_{key}', row[0])
            target.set_meta('migrated_from_sqlite', sqlite_path)
            target.set_meta('mode', mode)

        # ---- Devices (idempotent upsert by IP; conflict on device_id) ----
        with target.transaction():
            session = target._s()
            for row in _iter_sqlite(con, 'SELECT ip, state FROM devices ORDER BY ip'):
                ip, state_raw = row[0], row[1]
                source_id = f'device:{ip}'
                try:
                    state = json.loads(state_raw)
                except json.JSONDecodeError as exc:
                    report['errors'].append({'stage': 'device', 'ip': ip, 'error': str(exc)})
                    if stop_on_error:
                        report['ok'] = False
                        return report
                    continue
                state = dict(state)
                state['ip'] = ip
                device_id = state.get('device_id') or state.get('epoch') or ip
                state['device_id'] = device_id
                if _key_exists(session, 'device', source_id):
                    # Still refresh state if same identity
                    existing = session.get(Device, ip)
                    if existing:
                        src_id = device_id
                        dst_id = existing.device_id
                        if src_id and dst_id and src_id != dst_id:
                            report['errors'].append({
                                'stage': 'device', 'ip': ip,
                                'error': f'conflict at {ip}: sqlite device_id={src_id} pg={dst_id}',
                            })
                            if stop_on_error:
                                report['ok'] = False
                                return report
                        continue
                    skipped['devices'] += 1
                    continue
                existing = session.get(Device, ip)
                if existing is not None:
                    dst_id = existing.device_id
                    if device_id and dst_id and device_id != dst_id:
                        report['errors'].append({
                            'stage': 'device', 'ip': ip,
                            'error': f'conflict at {ip}: sqlite device_id={device_id} pg={dst_id}',
                        })
                        if stop_on_error:
                            report['ok'] = False
                            return report
                    skipped['devices'] += 1
                    _remember(session, 'device', source_id)
                    continue
                try:
                    target.save(state)
                    session.flush()
                    _remember(session, 'device', source_id)
                except Exception as exc:  # noqa: BLE001
                    report['errors'].append({'stage': 'device', 'ip': ip, 'error': str(exc)})
                    if stop_on_error:
                        report['ok'] = False
                        return report

        # ---- Models ----
        with target.transaction():
            session = target._s()
            try:
                model_rows = list(_iter_sqlite(con, 'SELECT ip, payload FROM models ORDER BY ip'))
            except sqlite3.OperationalError:
                model_rows = []
            for row in model_rows:
                ip, payload = row[0], row[1]
                source_id = f'model:{ip}'
                if _key_exists(session, 'model', source_id):
                    skipped['models'] += 1
                    continue
                if session.get(DeviceModel, ip) is not None:
                    skipped['models'] += 1
                    _remember(session, 'model', source_id)
                    continue
                target.save_model(ip, bytes(payload))
                session.flush()
                _remember(session, 'model', source_id)

        # ---- MAC index (rebuild from device_mac table if present, else from devices) ----
        with target.transaction():
            session = target._s()
            try:
                mac_rows = list(_iter_sqlite(
                    con, 'SELECT mac, ip, device_id, updated_at FROM device_mac ORDER BY mac'))
            except sqlite3.OperationalError:
                mac_rows = []
            for row in mac_rows:
                mac, ip, device_id, updated_at = row[0], row[1], row[2], row[3]
                try:
                    mac = normalize_mac(mac)
                except ValueError as exc:
                    report['errors'].append({'stage': 'device_mac', 'mac': row[0], 'error': str(exc)})
                    if stop_on_error:
                        report['ok'] = False
                        return report
                    continue
                if not mac:
                    continue
                source_id = f'mac:{mac}'
                if _key_exists(session, 'device_mac', source_id):
                    skipped['device_mac'] += 1
                    continue
                existing = session.get(DeviceMac, mac)
                if existing is not None:
                    if existing.ip != ip and existing.device_id != device_id:
                        report['errors'].append({
                            'stage': 'device_mac', 'mac': mac,
                            'error': f'mac {mac} already bound to {existing.ip}',
                        })
                        if stop_on_error:
                            report['ok'] = False
                            return report
                    skipped['device_mac'] += 1
                    _remember(session, 'device_mac', source_id)
                    continue
                session.merge(DeviceMac(
                    mac=mac, ip=ip, device_id=device_id or ip,
                    updated_at=str(updated_at or '')))
                session.flush()
                _remember(session, 'device_mac', source_id)

        # ---- Feature windows (uncapped SQL; idempotent by sqlite id) ----
        with target.transaction():
            session = target._s()
            for row in _iter_sqlite(
                    con, 'SELECT id, ip, ts, detail FROM windows ORDER BY id ASC'):
                sid, ip, ts, detail_raw = row[0], row[1], row[2], row[3]
                source_id = str(sid)
                if _key_exists(session, 'window', source_id):
                    skipped['windows'] += 1
                    continue
                try:
                    detail = json.loads(detail_raw) if isinstance(detail_raw, str) else dict(detail_raw)
                except (TypeError, json.JSONDecodeError):
                    detail = {'_raw': str(detail_raw)}
                fw = FeatureWindow(ip=ip, detail=detail, ts=_parse_ts(ts) or datetime.now(timezone.utc))
                session.add(fw)
                session.flush()
                _remember(session, 'window', source_id, dest_id=fw.id)

        # ---- Events (+ derived trust_history / security_alerts) ----
        with target.transaction():
            session = target._s()
            for row in _iter_sqlite(
                    con, 'SELECT id, ts, detail FROM events ORDER BY id ASC'):
                sid, ts, detail_raw = row[0], row[1], row[2]
                source_id = str(sid)
                if _key_exists(session, 'event', source_id):
                    skipped['events'] += 1
                    continue
                try:
                    detail = json.loads(detail_raw) if isinstance(detail_raw, str) else dict(detail_raw)
                except (TypeError, json.JSONDecodeError):
                    detail = {'_raw': str(detail_raw)}
                action = detail.get('action')
                ip = detail.get('ip')
                evt = DetectionEvent(
                    action=action, ip=ip, detail=detail,
                    ts=_parse_ts(ts) or datetime.now(timezone.utc))
                session.add(evt)
                session.flush()
                _remember(session, 'event', source_id, dest_id=evt.id)

                if action == 'tier_changed':
                    th_key = f'trust:{sid}'
                    if not _key_exists(session, 'trust_history', th_key):
                        th = TrustHistory(
                            ip=ip or '',
                            trust=detail.get('trust'),
                            previous_tier=detail.get('previous'),
                            tier=detail.get('tier'),
                            reason=detail.get('reason') or 'tier_changed',
                            detail=detail,
                            ts=_parse_ts(ts) or datetime.now(timezone.utc),
                        )
                        session.add(th)
                        session.flush()
                        _remember(session, 'trust_history', th_key, dest_id=th.id)
                    else:
                        skipped['trust_history'] += 1
                if action in ('enforcement_failed', 'detection_failed', 'attack_simulation_started'):
                    sa_key = f'alert:{sid}'
                    if not _key_exists(session, 'security_alert', sa_key):
                        sa = SecurityAlert(
                            ip=ip,
                            severity='error' if 'fail' in (action or '') else 'warning',
                            alert_type=action or 'event',
                            message=str(detail.get('error') or detail.get('attack_type') or action),
                            detail=detail,
                            ts=_parse_ts(ts) or datetime.now(timezone.utc),
                        )
                        session.add(sa)
                        session.flush()
                        _remember(session, 'security_alert', sa_key, dest_id=sa.id)
                    else:
                        skipped['security_alerts'] += 1

        # ---- Enforcement ----
        with target.transaction():
            session = target._s()
            try:
                enf_iter = _iter_sqlite(
                    con,
                    'SELECT id, ts, ip, desired_tier, applied_tier, action, result, '
                    'rule_id, counters, detail, error FROM enforcement ORDER BY id ASC')
            except sqlite3.OperationalError:
                enf_iter = []
            for row in enf_iter:
                sid = row[0]
                source_id = str(sid)
                if _key_exists(session, 'enforcement', source_id):
                    skipped['enforcement'] += 1
                    continue
                counters = row[8]
                detail = row[9]
                if isinstance(counters, str):
                    try:
                        counters = json.loads(counters)
                    except json.JSONDecodeError:
                        pass
                if isinstance(detail, str):
                    try:
                        detail = json.loads(detail)
                    except json.JSONDecodeError:
                        pass
                ee = EnforcementEvent(
                    ip=row[2], desired_tier=row[3], applied_tier=row[4],
                    action=row[5], result=row[6], rule_id=row[7],
                    counters=counters, detail=detail, error=row[10],
                    ts=_parse_ts(row[1]) or datetime.now(timezone.utc),
                )
                session.add(ee)
                session.flush()
                _remember(session, 'enforcement', source_id, dest_id=ee.id)

        # ---- Users → administrators ----
        with target.transaction():
            session = target._s()
            try:
                user_rows = list(_iter_sqlite(
                    con, 'SELECT username, password_hash, role FROM users ORDER BY username'))
            except sqlite3.OperationalError:
                user_rows = []
            for row in user_rows:
                username, password_hash, role = row[0], row[1], row[2]
                source_id = f'user:{username}'
                if _key_exists(session, 'user', source_id):
                    skipped['users'] += 1
                    continue
                if session.get(Administrator, username) is not None:
                    skipped['users'] += 1
                    report['warnings'].append(f'user {username} already exists; left unchanged')
                    _remember(session, 'user', source_id)
                    continue
                try:
                    session.add(Administrator(
                        username=username, password_hash=password_hash, role=role))
                    session.flush()
                    _remember(session, 'user', source_id)
                except IntegrityError:
                    session.rollback()
                    skipped['users'] += 1
                    report['warnings'].append(f'user {username} insert conflict; left unchanged')

        imported = _pg_counts(target)
        report['imported'] = imported
        report['skipped_existing'] = skipped
        report['import_keys'] = {
            'device': _import_key_count(target._s(), 'device'),
            'model': _import_key_count(target._s(), 'model'),
            'window': _import_key_count(target._s(), 'window'),
            'event': _import_key_count(target._s(), 'event'),
            'enforcement': _import_key_count(target._s(), 'enforcement'),
            'user': _import_key_count(target._s(), 'user'),
            'device_mac': _import_key_count(target._s(), 'device_mac'),
        }
        report['target_diagnostics'] = {
            'schema_version': target.get_meta('schema_version'),
            'integrity': target.integrity_check(),
        }

        mismatches = []
        # Primary entities: destination counts must equal source
        for key in ('devices', 'models', 'windows', 'events', 'enforcement', 'users', 'device_mac'):
            src_n = source_stats.get(key, 0) or 0
            dst_n = imported.get(key, -1)
            if src_n != dst_n:
                mismatches.append({'field': key, 'sqlite': src_n, 'postgresql': dst_n})
        # Derived: trust_history / security_alerts should be >= expected from events
        # (may be higher if runtime also wrote after cutover; for pure migrate equal)
        for key, expected_key in (
            ('trust_history', 'trust_history_expected'),
            ('security_alerts', 'security_alerts_expected'),
        ):
            src_n = source_stats.get(expected_key, 0) or 0
            dst_n = imported.get(key, 0) or 0
            if dst_n < src_n:
                mismatches.append({'field': key, 'sqlite_expected': src_n, 'postgresql': dst_n})
        # Import keys for history must match source counts (proves no silent skips)
        for entity, src_key in (
            ('window', 'windows'), ('event', 'events'), ('enforcement', 'enforcement'),
            ('device', 'devices'), ('model', 'models'),
        ):
            key_n = report['import_keys'].get(entity, 0)
            src_n = source_stats.get(src_key, 0) or 0
            if key_n != src_n:
                mismatches.append({
                    'field': f'import_keys.{entity}',
                    'sqlite': src_n,
                    'postgresql_keys': key_n,
                })

        report['mismatches'] = mismatches
        report['ok'] = not mismatches and not report['errors']
        if mismatches:
            report['warnings'].append('count mismatches present; review before cutover')
        with target.transaction():
            target.set_meta('last_migration_ok', '1' if report['ok'] else '0')
            target.set_meta(
                'last_migration_at',
                datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S'))
        return report
    finally:
        con.close()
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
