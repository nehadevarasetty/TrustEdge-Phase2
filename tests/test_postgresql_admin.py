"""PostgreSQL backend, SQLite→PG migration, and administrator auth tests.

Uses a disposable local PostgreSQL database when TRUSTEDGE_TEST_DATABASE_URL
is set (default: postgresql+psycopg://trustedge:trustedge_dev_only@127.0.0.1/trustedge_test).
Skips PG-dependent cases honestly when the server is unreachable.
"""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from trustedge import admin_auth, phase1_auth
from trustedge.backup import backup_sqlite
from trustedge.db.engine import ping_database
from trustedge.db.factory import open_storage
from trustedge.db.pg_storage import PgStorage
from trustedge.migrate_sqlite_to_pg import inspect_sqlite, migrate, snapshot_source
from trustedge.phase1_compat import handle
from trustedge.storage import Storage

DEFAULT_PG = (
    'postgresql+psycopg://trustedge:trustedge_dev_only@127.0.0.1:5432/trustedge_test'
)
PG_URL = os.environ.get('TRUSTEDGE_TEST_DATABASE_URL', DEFAULT_PG).strip()


def _pg_available() -> bool:
    health = ping_database(url=PG_URL)
    return bool(health.get('ok'))


def _wipe_pg():
    store = PgStorage(PG_URL, 'simulation')
    try:
        with store.transaction():
            for table in (
                'migration_import_keys',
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


@unittest.skipUnless(_pg_available(), 'PostgreSQL not reachable at TRUSTEDGE_TEST_DATABASE_URL')
class PostgreSQLStorageTests(unittest.TestCase):
    def setUp(self):
        _wipe_pg()
        self.store = PgStorage(PG_URL, 'simulation')

    def tearDown(self):
        self.store.close()

    def test_init_and_diagnostics(self):
        diag = self.store.diagnostics()
        self.assertEqual(diag['backend'], 'postgresql')
        self.assertEqual(diag['integrity'], 'ok')
        self.assertTrue(diag['database_health']['ok'])
        self.assertEqual(self.store.counts()['devices'], 0)

    def test_device_mac_and_model(self):
        with self.store.transaction():
            self.store.save({
                'ip': '10.0.0.5', 'name': 'cam', 'device_id': 'dev-1',
                'mac': 'AA:BB:CC:DD:EE:FF', 'desired_tier': 'TRUSTED', 'trust': 0.9,
            })
            self.store.save_model('10.0.0.5', b'fake-model')
        self.assertEqual(self.store.find_ip_by_mac('aa:bb:cc:dd:ee:ff'), '10.0.0.5')
        self.assertEqual(self.store.model('10.0.0.5'), b'fake-model')
        self.assertEqual(self.store.counts()['models'], 1)

    def test_unique_mac_conflict(self):
        with self.store.transaction():
            self.store.save({
                'ip': '10.0.0.1', 'name': 'a', 'device_id': 'a1',
                'mac': '11:22:33:44:55:66',
            })
        with self.assertRaises(ValueError):
            with self.store.transaction():
                self.store.save({
                    'ip': '10.0.0.2', 'name': 'b', 'device_id': 'b1',
                    'mac': '11:22:33:44:55:66',
                })

    def test_transaction_rollback(self):
        try:
            with self.store.transaction():
                self.store.save({'ip': '10.0.0.9', 'name': 'x', 'device_id': 'x1'})
                raise RuntimeError('boom')
        except RuntimeError:
            pass
        self.assertNotIn('10.0.0.9', self.store.devices())

    def test_events_windows_enforcement_pagination(self):
        with self.store.transaction():
            self.store.save({'ip': '10.0.0.3', 'name': 'd', 'device_id': 'd3'})
            for i in range(5):
                self.store.record_window('10.0.0.3', packets=i)
                self.store.event(action='window', ip='10.0.0.3', n=i)
            self.store.record_enforcement(
                action='apply', result='verified', ip='10.0.0.3',
                desired_tier='TRUSTED', applied_tier='TRUSTED')
            self.store.event(action='tier_changed', ip='10.0.0.3',
                             previous='CAUTIOUS', tier='TRUSTED', trust=0.8)
        self.assertEqual(len(self.store.windows(limit=2)), 2)
        self.assertEqual(len(self.store.events(limit=3)), 3)
        self.assertEqual(self.store.enforcement(limit=1)[0]['result'], 'verified')
        # trust_history side-table populated from tier_changed
        from sqlalchemy import select, func
        from trustedge.db.models import TrustHistory
        n = self.store._s().execute(select(func.count()).select_from(TrustHistory)).scalar()
        self.assertGreaterEqual(n, 1)

    def test_connection_failure_health(self):
        bad = ping_database(url='postgresql+psycopg://nobody:wrong@127.0.0.1:1/none')
        self.assertFalse(bad['ok'])
        self.assertIsNotNone(bad['error'])


@unittest.skipUnless(_pg_available(), 'PostgreSQL not reachable at TRUSTEDGE_TEST_DATABASE_URL')
class SqliteToPgMigrationTests(unittest.TestCase):
    def setUp(self):
        _wipe_pg()
        self.tmp = tempfile.TemporaryDirectory()
        self.sqlite_path = str(Path(self.tmp.name) / 'source.sqlite')
        src = Storage(self.sqlite_path, 'simulation')
        with src.transaction():
            src.save({
                'ip': '192.168.1.10', 'name': 'bulb', 'device_id': 'bulb-1',
                'mac': 'aa:bb:cc:00:11:22', 'desired_tier': 'CAUTIOUS',
            })
            src.save_model('192.168.1.10', b'model-bytes')
            src.record_window('192.168.1.10', packets=3)
            src.event(action='enrolled', ip='192.168.1.10')
            src.record_enforcement(
                action='apply', result='verified', ip='192.168.1.10',
                desired_tier='CAUTIOUS', applied_tier='CAUTIOUS')
            src.create_user('admin', phase1_auth.hash_password('AdminPass123!'), 'admin')
        src.close()

    def tearDown(self):
        self.tmp.cleanup()

    def test_dry_run_does_not_write_pg(self):
        report = migrate(self.sqlite_path, PG_URL, dry_run=True)
        self.assertTrue(report['ok'])
        self.assertEqual(report['source']['devices'], 1)
        store = PgStorage(PG_URL, 'simulation')
        try:
            self.assertEqual(store.counts()['devices'], 0)
        finally:
            store.close()

    def test_snapshot_is_readonly_source(self):
        snap = snapshot_source(self.sqlite_path, self.tmp.name)
        # Source mtime/size unchanged after RO open via inspect
        before = Path(self.sqlite_path).stat().st_mtime_ns
        inspect_sqlite(snap)
        after = Path(self.sqlite_path).stat().st_mtime_ns
        self.assertEqual(before, after)

    def test_full_import_idempotent_and_reconciles(self):
        report = migrate(self.sqlite_path, PG_URL, dry_run=False)
        self.assertTrue(report['ok'], report)
        self.assertEqual(report['imported']['devices'], 1)
        self.assertEqual(report['imported']['models'], 1)
        self.assertEqual(report['imported']['users'], 1)
        # Rerun must not duplicate / must not conflict
        report2 = migrate(self.sqlite_path, PG_URL, dry_run=False)
        self.assertTrue(report2['ok'], report2)
        self.assertEqual(report2['imported']['devices'], 1)
        self.assertEqual(report2['imported']['users'], 1)

    def test_identity_conflict_stops(self):
        migrate(self.sqlite_path, PG_URL, dry_run=False)
        # Poison PG device_id for same IP
        store = PgStorage(PG_URL, 'simulation')
        try:
            with store.transaction():
                store.save({
                    'ip': '192.168.1.10', 'name': 'bulb', 'device_id': 'OTHER-ID',
                    'mac': 'aa:bb:cc:00:11:22',
                })
        finally:
            store.close()
        report = migrate(self.sqlite_path, PG_URL, dry_run=False)
        self.assertFalse(report['ok'])
        self.assertTrue(any(e.get('stage') == 'device' for e in report['errors']))


class AdminAuthSqliteTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = str(Path(self.tmp.name) / 'auth.sqlite')
        self.store = Storage(self.path, 'simulation')

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def test_bootstrap_and_duplicate_prevention(self):
        name = admin_auth.bootstrap_admin(
            self.store, username='admin', password='AdminPass123!')
        self.assertEqual(name, 'admin')
        with self.assertRaises(RuntimeError):
            admin_auth.bootstrap_admin(
                self.store, username='admin2', password='AdminPass123!')

    def test_password_hash_argon2(self):
        h = admin_auth.hash_password('AdminPass123!')
        self.assertTrue(h.startswith('$argon2'))
        self.assertTrue(admin_auth.verify_password('AdminPass123!', h))
        self.assertFalse(admin_auth.verify_password('wrong-password!', h))

    def test_login_rate_limit(self):
        admin_auth.bootstrap_admin(
            self.store, username='admin', password='AdminPass123!')
        since = datetime.now(timezone.utc) - timedelta(seconds=60)
        with self.store.transaction():
            for _ in range(8):
                self.store.record_login_attempt('admin', '127.0.0.1', False, 'invalid')
        self.assertFalse(admin_auth.login_allowed(self.store, 'admin'))
        self.assertGreaterEqual(self.store.recent_failed_logins('admin', since), 8)

    def test_session_issue_and_revoke(self):
        admin_auth.bootstrap_admin(
            self.store, username='admin', password='AdminPass123!')
        token, jti, exp = admin_auth.issue_session(
            self.store, 'admin', 'admin', 'test-secret-key-for-jwt!!')
        self.assertTrue(token)
        decoded = admin_auth.decode_session(
            self.store, token, 'test-secret-key-for-jwt!!')
        self.assertEqual(decoded['username'], 'admin')
        with self.store.transaction():
            self.store.revoke_auth_session(jti)
        self.assertIsNone(admin_auth.decode_session(
            self.store, token, 'test-secret-key-for-jwt!!'))


class AdminApiCompatTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = str(Path(self.tmp.name) / 'api.sqlite')
        self.store = Storage(self.path, 'simulation')
        admin_auth.bootstrap_admin(
            self.store, username='admin', password='AdminPass123!')
        self.gateway = mock.Mock()
        self.gateway.storage = self.store
        self.gateway.status.return_value = {'ready': True, 'error': None}
        self.server = mock.Mock()
        self.server.gateway = self.gateway
        self.server.token = 'x' * 32
        self.server.mode = 'simulation'
        self.secret = phase1_auth.jwt_secret(self.server.token)

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def _login(self):
        code, body = handle(
            self.server, 'POST', '/auth/login', {},
            {'username': 'admin', 'password': 'AdminPass123!'}, None)
        self.assertEqual(code, 200)
        return body['data']['token']

    def test_unauthenticated_devices_rejected(self):
        code, body = handle(self.server, 'GET', '/devices', {}, None, None)
        self.assertEqual(code, 401)

    def test_public_status_has_no_database_details(self):
        code, body = handle(self.server, 'GET', '/status', {}, None, None)
        self.assertEqual(code, 200)
        data = body['data']
        self.assertNotIn('database', data)
        self.assertNotIn('diagnostics', data)
        self.assertNotIn('health', data)
        self.assertIn('ready', data)
        self.assertEqual(data.get('cloud_telemetry'), 'disabled')

    def test_login_and_admin_overview(self):
        token = self._login()
        code, body = handle(
            self.server, 'GET', '/admin/overview', {}, None, token)
        self.assertEqual(code, 200)
        self.assertEqual(body['data']['database']['backend'], 'sqlite')
        self.assertIn('tiers', body['data'])

    def test_password_change_and_session_revoke(self):
        token = self._login()
        code, body = handle(
            self.server, 'POST', '/admin/password', {},
            {'current_password': 'AdminPass123!', 'new_password': 'NewAdminPass9!'},
            token)
        self.assertEqual(code, 200)
        # Old token jti should be revoked
        code2, _ = handle(self.server, 'GET', '/admin/profile', {}, None, token)
        self.assertEqual(code2, 401)
        # New login works
        code3, body3 = handle(
            self.server, 'POST', '/auth/login', {},
            {'username': 'admin', 'password': 'NewAdminPass9!'}, None)
        self.assertEqual(code3, 200)

    def test_logout_revokes(self):
        token = self._login()
        code, _ = handle(self.server, 'POST', '/auth/logout', {}, {}, token)
        self.assertEqual(code, 200)
        code2, _ = handle(self.server, 'GET', '/admin/profile', {}, None, token)
        self.assertEqual(code2, 401)


@unittest.skipUnless(_pg_available(), 'PostgreSQL not reachable at TRUSTEDGE_TEST_DATABASE_URL')
class AdminApiPostgresTests(unittest.TestCase):
    def setUp(self):
        _wipe_pg()
        self.store = PgStorage(PG_URL, 'simulation')
        admin_auth.bootstrap_admin(
            self.store, username='admin', password='AdminPass123!')
        self.gateway = mock.Mock()
        self.gateway.storage = self.store
        self.gateway.status.return_value = {'ready': True, 'error': None}
        self.server = mock.Mock()
        self.server.gateway = self.gateway
        self.server.token = 'y' * 32
        self.server.mode = 'simulation'

    def tearDown(self):
        self.store.close()

    def test_pg_admin_overview_backend(self):
        code, body = handle(
            self.server, 'POST', '/auth/login', {},
            {'username': 'admin', 'password': 'AdminPass123!'}, None)
        self.assertEqual(code, 200)
        token = body['data']['token']
        code2, body2 = handle(
            self.server, 'GET', '/admin/overview', {}, None, token)
        self.assertEqual(code2, 200)
        self.assertEqual(body2['data']['database']['backend'], 'postgresql')


class FactoryTests(unittest.TestCase):
    def test_sqlite_factory(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / 't.sqlite')
            # Explicit empty URL must win over ambient TRUSTEDGE_DATABASE_URL.
            with mock.patch.dict(os.environ, {'TRUSTEDGE_DATABASE_URL': ''}, clear=False):
                store = open_storage(path, 'simulation', database_url='')
                try:
                    self.assertIsInstance(store, Storage)
                finally:
                    store.close()

    @unittest.skipUnless(_pg_available(), 'PostgreSQL not reachable')
    def test_pg_factory_from_url(self):
        store = open_storage(None, 'simulation', database_url=PG_URL)
        try:
            self.assertIsInstance(store, PgStorage)
        finally:
            store.close()


if __name__ == '__main__':
    unittest.main()
