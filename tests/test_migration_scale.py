"""Lab-scale SQLite→PostgreSQL migration regression (uncapped + idempotent)."""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path

from sqlalchemy import text

from trustedge.db.engine import ping_database
from trustedge.db.pg_storage import PgStorage
from trustedge.migrate_sqlite_to_pg import inspect_sqlite, migrate
from trustedge.storage import Storage

DEFAULT_PG = (
    'postgresql+psycopg://trustedge:trustedge_dev_only@127.0.0.1:5432/trustedge_test'
)
PG_URL = os.environ.get('TRUSTEDGE_TEST_DATABASE_URL', DEFAULT_PG).strip()


def _pg_available() -> bool:
    return bool(ping_database(url=PG_URL).get('ok'))


def _wipe():
    store = PgStorage(PG_URL, 'simulation')
    try:
        with store.transaction():
            for table in (
                'migration_import_keys', 'backup_records', 'login_attempts',
                'administrative_audit_logs', 'authentication_sessions',
                'security_alerts', 'trust_history', 'enforcement_events',
                'detection_events', 'feature_windows', 'device_models',
                'device_mac', 'system_health', 'devices', 'administrators',
                'te_metadata',
            ):
                store._s().execute(text(f'TRUNCATE TABLE {table} CASCADE'))
    finally:
        store.close()


def _build_fixture(path: str, *, n_windows=1500, n_events=10000, n_enforcement=50):
    store = Storage(path, 'simulation')
    devices = [
        ('10.50.0.1', 'aa:bb:cc:50:00:01', 'dev-1', 0.9, 'TRUSTED'),
        ('10.50.0.2', 'aa:bb:cc:50:00:02', 'dev-2', 0.7, 'CAUTIOUS'),
        ('10.50.0.3', 'aa:bb:cc:50:00:03', 'dev-3', 0.85, 'TRUSTED'),
        ('10.50.0.4', 'aa:bb:cc:50:00:04', 'dev-4', 0.6, 'CAUTIOUS'),
        ('10.50.0.5', 'aa:bb:cc:50:00:05', 'dev-5', 0.3, 'QUARANTINE'),
    ]
    try:
        with store.transaction():
            for ip, mac, did, trust, tier in devices:
                store.save({
                    'ip': ip, 'name': did, 'mac': mac, 'device_id': did,
                    'trust': trust, 'desired_tier': tier, 'applied_tier': tier,
                })
                store.save_model(ip, f'model-{did}'.encode())
            store.db.executemany(
                'INSERT INTO windows(ip,detail) VALUES (?,?)',
                [(devices[i % 5][0], json.dumps({'i': i, 'packets': i % 17}))
                 for i in range(n_windows)])
            evt = []
            for i in range(n_events):
                ip = devices[i % 5][0]
                if i % 11 == 0:
                    detail = {
                        'action': 'tier_changed', 'ip': ip, 'trust': 0.5,
                        'previous': 'CAUTIOUS', 'tier': 'TRUSTED', 'n': i,
                    }
                elif i % 23 == 0:
                    detail = {
                        'action': 'enforcement_failed', 'ip': ip,
                        'error': 'nft', 'n': i,
                    }
                else:
                    detail = {'action': 'window', 'ip': ip, 'n': i}
                evt.append((json.dumps(detail),))
            store.db.executemany('INSERT INTO events(detail) VALUES (?)', evt)
            for i in range(n_enforcement):
                ip = devices[i % 5][0]
                store.record_enforcement(
                    action='apply', result='verified', ip=ip,
                    desired_tier=devices[i % 5][4], applied_tier=devices[i % 5][4],
                )
    finally:
        store.close()
    return inspect_sqlite(path)


@unittest.skipUnless(_pg_available(), 'PostgreSQL not reachable')
class LabScaleMigrationTests(unittest.TestCase):
    def setUp(self):
        _wipe()
        self.tmp = tempfile.TemporaryDirectory()
        self.path = str(Path(self.tmp.name) / 'lab_scale.sqlite')
        self.source = _build_fixture(self.path)

    def tearDown(self):
        self.tmp.cleanup()

    def test_full_counts_idempotent_and_source_unchanged(self):
        before = Path(self.path).read_bytes()
        sha1 = hashlib.sha256(before).hexdigest()
        mtime1 = Path(self.path).stat().st_mtime_ns

        report = migrate(self.path, PG_URL, dry_run=False)
        self.assertTrue(report['ok'], report)
        self.assertEqual(report['imported']['devices'], 5)
        self.assertEqual(report['imported']['models'], 5)
        self.assertEqual(report['imported']['windows'], 1500)
        self.assertEqual(report['imported']['events'], 10000)
        self.assertEqual(report['imported']['enforcement'], 50)
        self.assertEqual(report['imported']['device_mac'], 5)
        self.assertGreaterEqual(report['imported']['trust_history'], 1)
        self.assertGreaterEqual(report['imported']['security_alerts'], 1)

        # Second run: no duplicates
        report2 = migrate(self.path, PG_URL, dry_run=False)
        self.assertTrue(report2['ok'], report2)
        self.assertEqual(report2['imported']['windows'], 1500)
        self.assertEqual(report2['imported']['events'], 10000)
        self.assertEqual(report2['imported']['enforcement'], 50)
        self.assertEqual(report2['imported']['devices'], 5)

        after = Path(self.path).read_bytes()
        self.assertEqual(hashlib.sha256(after).hexdigest(), sha1)
        self.assertEqual(Path(self.path).stat().st_mtime_ns, mtime1)

    def test_over_ten_thousand_events_no_hidden_cap(self):
        big = str(Path(self.tmp.name) / 'big.sqlite')
        _build_fixture(big, n_windows=2500, n_events=12000, n_enforcement=100)
        _wipe()
        report = migrate(big, PG_URL, dry_run=False)
        self.assertTrue(report['ok'], report)
        self.assertEqual(report['imported']['windows'], 2500)
        self.assertEqual(report['imported']['events'], 12000)
        report2 = migrate(big, PG_URL, dry_run=False)
        self.assertTrue(report2['ok'], report2)
        self.assertEqual(report2['imported']['windows'], 2500)
        self.assertEqual(report2['imported']['events'], 12000)

    def test_interrupt_resume_via_keys(self):
        # Simulate partial import: migrate once, delete some keys+rows mid-set, remigrate.
        report = migrate(self.path, PG_URL, dry_run=False)
        self.assertTrue(report['ok'], report)
        store = PgStorage(PG_URL, 'simulation')
        try:
            with store.transaction():
                # Delete last 100 window keys and their dest rows to simulate crash mid-import.
                rows = store._s().execute(text(
                    "SELECT source_id, dest_id FROM migration_import_keys "
                    "WHERE entity='window' ORDER BY source_id::bigint DESC LIMIT 100"
                )).fetchall()
                for source_id, dest_id in rows:
                    if dest_id:
                        store._s().execute(
                            text('DELETE FROM feature_windows WHERE id=:i'), {'i': dest_id})
                    store._s().execute(
                        text("DELETE FROM migration_import_keys WHERE entity='window' "
                             "AND source_id=:s"), {'s': source_id})
            self.assertEqual(store.counts()['windows'], 1400)
        finally:
            store.close()
        resumed = migrate(self.path, PG_URL, dry_run=False)
        self.assertTrue(resumed['ok'], resumed)
        self.assertEqual(resumed['imported']['windows'], 1500)

    def test_identity_conflict_aborts(self):
        migrate(self.path, PG_URL, dry_run=False)
        store = PgStorage(PG_URL, 'simulation')
        try:
            with store.transaction():
                state = store.devices()['10.50.0.1']
                state = dict(state)
                state['device_id'] = 'OTHER'
                store.save(state)
        finally:
            store.close()
        report = migrate(self.path, PG_URL, dry_run=False)
        self.assertFalse(report['ok'])
        self.assertTrue(any(e.get('stage') == 'device' for e in report['errors']))


if __name__ == '__main__':
    unittest.main()
