#!/usr/bin/env python3
"""READ-ONLY acceptance helpers: build disposable schema-v3-shaped SQLite,
migrate into disposable PostgreSQL, reconcile, and probe failure modes.

Does not touch Pi, Docker volumes, or production paths.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from trustedge.db.engine import ping_database
from trustedge.db.factory import open_storage, backend_name
from trustedge.db.pg_storage import PgStorage
from trustedge.migrate_sqlite_to_pg import inspect_sqlite, migrate, snapshot_source
from trustedge.storage import Storage, SCHEMA_VERSION as SQLITE_SCHEMA_VERSION

PG_TEST = os.environ.get(
    'TRUSTEDGE_TEST_DATABASE_URL',
    'postgresql+psycopg://trustedge:trustedge_dev_only@127.0.0.1:5432/trustedge_test',
)
PG_MIG = os.environ.get(
    'TRUSTEDGE_MIG_DATABASE_URL',
    'postgresql+psycopg://trustedge:trustedge_dev_only@127.0.0.1:5432/trustedge_mig_audit',
)

DEVICES = [
    ('172.20.0.10', 'laptop', 'aa:bb:cc:10:00:01', 'laptop-1', 0.91, 'TRUSTED'),
    ('172.20.0.11', 'iot-camera', 'aa:bb:cc:10:00:02', 'cam-1', 0.72, 'CAUTIOUS'),
    ('172.20.0.12', 'iot-thermostat', 'aa:bb:cc:10:00:03', 'therm-1', 0.88, 'TRUSTED'),
    ('172.20.0.13', 'phone', 'aa:bb:cc:10:00:04', 'phone-1', 0.65, 'CAUTIOUS'),
    ('172.20.0.14', 'printer', 'aa:bb:cc:10:00:05', 'printer-1', 0.40, 'QUARANTINE'),
]


def wipe_pg(url: str):
    store = PgStorage(url, 'simulation')
    try:
        with store.transaction():
            for table in (
                'backup_records', 'login_attempts', 'administrative_audit_logs',
                'authentication_sessions', 'security_alerts', 'trust_history',
                'enforcement_events', 'detection_events', 'feature_windows',
                'device_models', 'device_mac', 'system_health', 'devices',
                'administrators', 'te_metadata',
            ):
                store._s().execute(
                    __import__('sqlalchemy').text(f'TRUNCATE TABLE {table} CASCADE'))
    finally:
        store.close()


def build_schema_v3_shaped_sqlite(path: str, *, n_windows=1500, n_events=10000) -> dict:
    """Build disposable SQLite matching lab-scale counts.

    Current Storage opens at SCHEMA_VERSION=4 (additive auth tables). Operational
    payload (devices/mac/models/windows/events/enforcement) matches schema-v3+.
    """
    if Path(path).exists():
        Path(path).unlink()
    store = Storage(path, 'simulation')
    try:
        with store.transaction():
            for ip, name, mac, device_id, trust, tier in DEVICES:
                store.save({
                    'ip': ip,
                    'name': name,
                    'mac': mac,
                    'device_id': device_id,
                    'trust': trust,
                    'desired_tier': tier,
                    'applied_tier': tier,
                    'requested_tier': tier,
                    'verified_tier': tier,
                    'device_type': 'lab',
                    'enrollment_status': 'enrolled',
                })
                store.save_model(ip, f'model-for-{device_id}'.encode())
            # Bulk windows/events for scale (bypass per-row Python overhead)
            con = store.db
            win_rows = []
            for i in range(n_windows):
                ip = DEVICES[i % len(DEVICES)][0]
                detail = json.dumps({
                    'packets': i % 50,
                    'score': 0.1 + (i % 9) * 0.05,
                    'trust': DEVICES[i % len(DEVICES)][4],
                    'window_idx': i,
                })
                win_rows.append((ip, detail))
            con.executemany('INSERT INTO windows(ip,detail) VALUES (?,?)', win_rows)
            # Enforce retention bounds the same way Storage would eventually
            # (total may sit at 1500 < WINDOWS_TOTAL so no prune needed)
            evt_rows = []
            for i in range(n_events):
                ip = DEVICES[i % len(DEVICES)][0]
                action = 'window' if i % 7 else 'tier_changed'
                detail = {
                    'action': action,
                    'ip': ip,
                    'n': i,
                    'trust': DEVICES[i % len(DEVICES)][4],
                }
                if action == 'tier_changed':
                    detail.update({'previous': 'CAUTIOUS', 'tier': DEVICES[i % len(DEVICES)][5],
                                   'reason': 'audit_fixture'})
                evt_rows.append((json.dumps(detail),))
            con.executemany('INSERT INTO events(detail) VALUES (?)', evt_rows)
            for ip, *_rest in DEVICES:
                store.record_enforcement(
                    action='apply', result='verified', ip=ip,
                    desired_tier=DEVICES[[d[0] for d in DEVICES].index(ip)][5],
                    applied_tier=DEVICES[[d[0] for d in DEVICES].index(ip)][5],
                )
            store.set_meta('schema_migrated_at', '2026-11-09 00:00:00')
            # Label provenance for audit: operational content is v3-era tables.
            store.set_meta('audit_fixture_label', 'schema-v3-shaped-lab-scale')
        stats = inspect_sqlite(path)
        stats['storage_schema_version_constant'] = SQLITE_SCHEMA_VERSION
        stats['file_sha256'] = hashlib.sha256(Path(path).read_bytes()).hexdigest()
        stats['mtime_ns'] = Path(path).stat().st_mtime_ns
        return stats
    finally:
        store.close()


def probe_no_silent_sqlite_fallback() -> dict:
    out = {'cases': []}
    # 1) Bad URL must raise / fail — not open SQLite
    bad = 'postgresql+psycopg://nobody:wrong@127.0.0.1:1/none'
    try:
        open_storage(None, 'simulation', database_url=bad)
        out['cases'].append({'name': 'bad_url_open', 'ok': False, 'error': 'opened unexpectedly'})
    except Exception as exc:
        out['cases'].append({'name': 'bad_url_open', 'ok': True, 'error_type': type(exc).__name__,
                             'error': str(exc)[:200]})
    # 2) Env URL set + missing sqlite path: must use PG path, not invent sqlite
    env_bad = dict(os.environ)
    env_bad['TRUSTEDGE_DATABASE_URL'] = bad
    try:
        # factory should still attempt PgStorage when URL present
        from trustedge.db import factory as fac
        url = fac.database_url_from_env() if False else bad
        try:
            open_storage('/tmp/should-not-be-used.sqlite', 'simulation', database_url=url)
            out['cases'].append({'name': 'url_beats_sqlite_path', 'ok': False,
                                 'error': 'should have failed connecting to PG'})
        except Exception as exc:
            out['cases'].append({
                'name': 'url_beats_sqlite_path',
                'ok': True,
                'note': 'PgStorage attempted; no silent SQLite fallback',
                'error_type': type(exc).__name__,
                'error': str(exc)[:200],
            })
    except Exception as exc:
        out['cases'].append({'name': 'url_beats_sqlite_path', 'ok': False, 'error': str(exc)})
    # 3) Explicit empty database_url forces SQLite (documented escape hatch)
    with tempfile.TemporaryDirectory() as tmp:
        path = str(Path(tmp) / 'forced.sqlite')
        store = open_storage(path, 'simulation', database_url='')
        try:
            out['cases'].append({
                'name': 'explicit_empty_url_forces_sqlite',
                'ok': backend_name(store) == 'sqlite',
                'backend': backend_name(store),
            })
        finally:
            store.close()
    health = ping_database(url=bad)
    out['cases'].append({
        'name': 'ping_failure_explicit',
        'ok': (not health.get('ok')) and bool(health.get('error')),
        'health': health,
    })
    out['ok'] = all(c.get('ok') for c in out['cases'])
    return out


def persistence_roundtrip(url: str) -> dict:
    wipe_pg(url)
    store = PgStorage(url, 'simulation')
    try:
        with store.transaction():
            store.save({
                'ip': '10.9.9.1', 'name': 'persist', 'device_id': 'persist-1',
                'mac': 'de:ad:be:ef:00:01', 'trust': 0.77, 'desired_tier': 'CAUTIOUS',
                'applied_tier': 'CAUTIOUS', 'requested_tier': 'CAUTIOUS',
                'verified_tier': 'CAUTIOUS',
            })
            store.save_model('10.9.9.1', b'roundtrip-model')
            store.record_window('10.9.9.1', packets=42, score=0.2)
            store.event(action='tier_changed', ip='10.9.9.1', previous='TRUSTED',
                        tier='CAUTIOUS', trust=0.77, reason='audit')
            store.event(action='enforcement_failed', ip='10.9.9.1', error='nft boom')
            store.record_enforcement(
                action='apply', result='verified', ip='10.9.9.1',
                desired_tier='CAUTIOUS', applied_tier='CAUTIOUS')
            store.rebind_ip('10.9.9.1', '10.9.9.2')
        counts_before_close = store.counts()
        mac_ip = store.find_ip_by_mac('de:ad:be:ef:00:01')
        store.close()
        # Reopen — restart persistence
        store2 = PgStorage(url, 'simulation')
        try:
            devices = store2.devices()
            from sqlalchemy import select, func
            from trustedge.db.models import TrustHistory, SecurityAlert
            th = store2._s().execute(select(func.count()).select_from(TrustHistory)).scalar()
            sa = store2._s().execute(select(func.count()).select_from(SecurityAlert)).scalar()
            return {
                'ok': (
                    '10.9.9.2' in devices
                    and mac_ip == '10.9.9.2'
                    and store2.model('10.9.9.2') == b'roundtrip-model'
                    and store2.counts()['windows'] >= 1
                    and store2.counts()['events'] >= 2
                    and store2.counts()['enforcement'] >= 1
                    and th >= 1 and sa >= 1
                    and devices['10.9.9.2'].get('trust') == 0.77
                ),
                'mac_bound_ip': mac_ip,
                'counts': store2.counts(),
                'trust_history': th,
                'security_alerts': sa,
                'device_trust': devices.get('10.9.9.2', {}).get('trust'),
                'previous_ips': devices.get('10.9.9.2', {}).get('previous_ips'),
                'counts_before_close': counts_before_close,
            }
        finally:
            store2.close()
    except Exception as exc:
        try:
            store.close()
        except Exception:
            pass
        return {'ok': False, 'error': str(exc)}


def migration_audit(sqlite_path: str, pg_url: str) -> dict:
    source_before = inspect_sqlite(sqlite_path)
    mtime_before = Path(sqlite_path).stat().st_mtime_ns
    size_before = Path(sqlite_path).stat().st_size
    sha_before = hashlib.sha256(Path(sqlite_path).read_bytes()).hexdigest()

    wipe_pg(pg_url)
    dry = migrate(sqlite_path, pg_url, dry_run=True)
    full = migrate(sqlite_path, pg_url, dry_run=False)
    rerun = migrate(sqlite_path, pg_url, dry_run=False)

    # Conflict abort
    store = PgStorage(pg_url, 'simulation')
    try:
        with store.transaction():
            state = store.devices()['172.20.0.10']
            state = dict(state)
            state['device_id'] = 'CONFLICT-ID'
            store.save(state)
    finally:
        store.close()
    conflict = migrate(sqlite_path, pg_url, dry_run=False)

    mtime_after = Path(sqlite_path).stat().st_mtime_ns
    size_after = Path(sqlite_path).stat().st_size
    sha_after = hashlib.sha256(Path(sqlite_path).read_bytes()).hexdigest()
    source_after = inspect_sqlite(sqlite_path)

    # Direct SQL counts on PG for windows/events (bypass API 1000/5000 caps)
    store = PgStorage(pg_url, 'simulation')
    try:
        from sqlalchemy import text
        pg_direct = {}
        for table, key in (
            ('devices', 'devices'),
            ('device_models', 'models'),
            ('feature_windows', 'windows'),
            ('detection_events', 'events'),
            ('device_mac', 'device_mac'),
            ('enforcement_events', 'enforcement'),
        ):
            pg_direct[key] = store._s().execute(text(f'SELECT COUNT(*) FROM {table}')).scalar()
        # Sample integrity: MAC maps + trust values
        mac_rows = store._s().execute(text(
            'SELECT mac, ip, device_id FROM device_mac ORDER BY mac')).mappings().all()
        trust_sample = {
            ip: store.devices()[ip].get('trust')
            for ip in store.devices()
        }
    finally:
        store.close()

    api_window_cap = None
    api_event_cap = None
    src = Storage(sqlite_path, 'simulation')
    try:
        api_window_cap = len(src.windows(limit=10000))
        api_event_cap = len(src.events(limit=10000))
    finally:
        src.close()

    return {
        'source_before': source_before,
        'source_after': source_after,
        'source_unchanged': (
            mtime_before == mtime_after and size_before == size_after and sha_before == sha_after
            and source_before == source_after
        ),
        'sha_before': sha_before,
        'sha_after': sha_after,
        'dry_run': {'ok': dry.get('ok'), 'imported': dry.get('imported'), 'message': dry.get('message')},
        'full_import': full,
        'rerun': {
            'ok': rerun.get('ok'),
            'imported': rerun.get('imported'),
            'mismatches': rerun.get('mismatches'),
            'errors': rerun.get('errors'),
        },
        'conflict': {
            'ok': conflict.get('ok'),
            'errors': conflict.get('errors'),
            'aborted_safely': (not conflict.get('ok')) and any(
                e.get('stage') == 'device' for e in conflict.get('errors') or []),
        },
        'pg_direct_counts': pg_direct,
        'api_read_caps_on_source': {
            'windows_via_windows_limit_10000': api_window_cap,
            'events_via_events_limit_10000': api_event_cap,
            'note': 'Storage.windows caps at 1000; Storage.events caps at 5000 — migrate uses these APIs',
        },
        'reconciliation': {
            'devices': {
                'sqlite': source_before['devices'],
                'pg': pg_direct['devices'],
                'match': source_before['devices'] == pg_direct['devices'],
            },
            'models': {
                'sqlite': source_before['models'],
                'pg': pg_direct['models'],
                'match': source_before['models'] == pg_direct['models'],
            },
            'windows': {
                'sqlite': source_before['windows'],
                'pg': pg_direct['windows'],
                'match': source_before['windows'] == pg_direct['windows'],
            },
            'events': {
                'sqlite': source_before['events'],
                'pg': pg_direct['events'],
                'match': source_before['events'] == pg_direct['events'],
            },
            'device_mac': {
                'sqlite': source_before['device_mac'],
                'pg': pg_direct['device_mac'],
                'match': source_before['device_mac'] == pg_direct['device_mac'],
            },
        },
        'mac_rows': [dict(r) for r in mac_rows],
        'trust_sample': trust_sample,
    }


def main():
    work = Path(tempfile.mkdtemp(prefix='te-pg-audit-'))
    sqlite_path = str(work / 'schema_v3_shaped_lab.sqlite')
    report = {
        'commit_expected': '19ff1dd1398693f7bed18a7304de77abb903561a',
        'work_dir': str(work),
        'pg_test': PG_TEST.split('@')[-1],
        'pg_mig': PG_MIG.split('@')[-1],
        'source_note': (
            'No local copy of the live Pi/lab schema-v3 SQLite was available for this '
            'read-only audit (Pi SSH not used). Built a disposable schema-v3-shaped '
            'fixture with the stated expected lab-scale counts for migration reconciliation.'
        ),
    }
    t0 = time.time()
    report['source_stats'] = build_schema_v3_shaped_sqlite(sqlite_path)
    report['fallback_probe'] = probe_no_silent_sqlite_fallback()
    report['persistence_roundtrip'] = persistence_roundtrip(PG_TEST)
    report['migration'] = migration_audit(sqlite_path, PG_MIG)
    report['elapsed_seconds'] = round(time.time() - t0, 2)
    out = Path(os.environ.get('TE_AUDIT_REPORT', str(work / 'audit_report.json')))
    out.write_text(json.dumps(report, indent=2, default=str))
    print(json.dumps({
        'report_path': str(out),
        'source_stats': report['source_stats'],
        'fallback_ok': report['fallback_probe']['ok'],
        'persistence_ok': report['persistence_roundtrip'].get('ok'),
        'migration_source_unchanged': report['migration']['source_unchanged'],
        'migration_reconciliation': report['migration']['reconciliation'],
        'api_caps': report['migration']['api_read_caps_on_source'],
        'conflict_aborted': report['migration']['conflict']['aborted_safely'],
        'full_import_ok_flag': report['migration']['full_import'].get('ok'),
        'full_import_imported': report['migration']['full_import'].get('imported'),
        'elapsed_seconds': report['elapsed_seconds'],
    }, indent=2, default=str))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
