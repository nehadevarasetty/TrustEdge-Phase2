"""Backend completion: migrations, identity, enforcement audit, auth, backup."""
import json
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from trustedge.api import LocalServer
from trustedge.backup import backup_sqlite, restore_into, validate_sqlite
from trustedge.phase1_compat import device_view, handle
from trustedge.policy import PolicyError, SimulationPolicy
from trustedge.registry import new_device
from trustedge.service import Gateway
from trustedge.storage import (
    EVENTS_TOTAL, SCHEMA_VERSION, Storage, normalize_mac,
)


class VerifiedPolicy:
    fail = False
    verify = True

    def apply(self, devices):
        if self.fail:
            raise PolicyError('nft rejected')
        if not self.verify:
            return {'table': 'broken', 'verified': False}
        return {'table': 'fake', 'device_count': len(devices), 'verified': True}


class FreshAndMigrationTests(unittest.TestCase):
    def test_fresh_database_initializes_v3(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / 'fresh.sqlite')
            store = Storage(path, 'simulation')
            self.assertEqual(store.get_meta('schema_version'), str(SCHEMA_VERSION))
            self.assertEqual(store.integrity_check(), 'ok')
            diag = store.diagnostics()
            self.assertEqual(diag['journal_mode'].lower(), 'wal')
            self.assertTrue(diag['foreign_keys'])
            self.assertEqual(diag['busy_timeout_ms'], 5000)
            store.close()

    def test_migrate_existing_v1_and_idempotent_rerun(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / 'legacy.sqlite')
            con = sqlite3.connect(path)
            con.executescript("""
                CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT);
                CREATE TABLE devices (ip TEXT PRIMARY KEY, state TEXT NOT NULL);
                CREATE TABLE models (
                    ip TEXT PRIMARY KEY REFERENCES devices(ip) ON DELETE CASCADE,
                    payload BLOB NOT NULL);
                CREATE TABLE windows (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ip TEXT NOT NULL REFERENCES devices(ip) ON DELETE CASCADE,
                    ts TEXT DEFAULT CURRENT_TIMESTAMP,
                    detail TEXT NOT NULL);
                CREATE TABLE events (
                    id INTEGER PRIMARY KEY,
                    ts TEXT DEFAULT CURRENT_TIMESTAMP,
                    detail TEXT NOT NULL);
                CREATE TABLE users (
                    username TEXT PRIMARY KEY,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
                INSERT INTO metadata VALUES ('mode', 'simulation');
            """)
            state = new_device('192.168.50.40', 'legacy-cam', ['192.168.50.1'],
                              'iot-camera', mac='AA:BB:CC:DD:EE:01')
            con.execute('INSERT INTO devices VALUES (?,?)',
                        ('192.168.50.40', json.dumps(state)))
            con.commit()
            con.close()

            store = Storage(path, 'simulation')
            self.assertEqual(store.get_meta('schema_version'), str(SCHEMA_VERSION))
            self.assertEqual(store.counts()['devices'], 1)
            self.assertEqual(store.find_ip_by_mac('aa:bb:cc:dd:ee:01'), '192.168.50.40')
            store.close()

            again = Storage(path, 'simulation')
            self.assertEqual(again.get_meta('schema_version'), str(SCHEMA_VERSION))
            self.assertEqual(again.counts()['devices'], 1)
            again.close()


class TransactionAndConcurrencyTests(unittest.TestCase):
    def test_transaction_rollback(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / 'txn.sqlite')
            store = Storage(path, 'simulation')
            device = new_device('192.168.50.41', 'cam', ['192.168.50.1'], 'iot-camera')
            with store.transaction():
                store.save(device)
            self.assertEqual(store.counts()['devices'], 1)
            try:
                with store.transaction():
                    store.event(action='should_rollback')
                    store.db.execute('INSERT INTO devices VALUES (?,?)',
                                     ('192.168.50.42', 'not-json'))
                    raise RuntimeError('boom')
            except RuntimeError:
                pass
            self.assertEqual(store.counts()['devices'], 1)
            self.assertFalse(any(e.get('action') == 'should_rollback'
                                 for e in store.events(limit=50)))
            store.close()

    def test_concurrent_reads_and_writes(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / 'conc.sqlite')
            store = Storage(path, 'simulation')
            with store.transaction():
                store.save(new_device('192.168.50.50', 'a', ['192.168.50.1'], 'iot-camera'))
            errors = []

            def writer(n):
                try:
                    s = Storage(path, 'simulation')
                    for i in range(20):
                        with s.transaction():
                            s.event(action='concurrent', n=n, i=i)
                    s.close()
                except Exception as exc:  # noqa: BLE001 — collect for assertion
                    errors.append(exc)

            threads = [threading.Thread(target=writer, args=(i,)) for i in range(4)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=30)
            self.assertEqual(errors, [])
            reader = Storage(path, 'simulation')
            self.assertGreaterEqual(reader.counts()['events'], 80)
            reader.close()
            store.close()


class DeviceLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = str(Path(self.tmp.name) / 'dev.sqlite')
        self.store = Storage(self.path, 'simulation')
        self.g = Gateway(self.store, VerifiedPolicy())
        self.g.reconcile()

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def test_enrollment_and_duplicate_prevention(self):
        ip = self.g.register('192.168.50.60', 'cam', ['192.168.50.1'], 'iot-camera',
                             mac='11:22:33:44:55:66')
        self.assertEqual(ip, '192.168.50.60')
        d = self.store.devices()[ip]
        self.assertEqual(d['mac'], '11:22:33:44:55:66')
        self.assertTrue(d.get('device_id'))
        with self.assertRaises(ValueError):
            self.g.register('192.168.50.60', 'other', ['192.168.50.1'], 'iot-camera')

    def test_ip_change_preserves_identity_via_mac(self):
        ip = self.g.register('192.168.50.70', 'cam', ['192.168.50.1'], 'iot-camera',
                             mac='aa:bb:cc:dd:ee:70')
        d = self.store.devices()[ip]
        device_id = d['device_id']
        with self.store.transaction():
            self.store.save_model(ip, b'model-bytes')
            self.store.record_window(ip, trust=0.8, score=0.2, reason='ok')
        new_ip = self.g.register('192.168.50.71', 'cam', ['192.168.50.1'], 'iot-camera',
                                 mac='AA-BB-CC-DD-EE-70')
        self.assertEqual(new_ip, '192.168.50.71')
        self.assertNotIn('192.168.50.70', self.store.devices())
        moved = self.store.devices()[new_ip]
        self.assertEqual(moved['device_id'], device_id)
        self.assertIn('192.168.50.70', moved['previous_ips'])
        self.assertEqual(self.store.model(new_ip), b'model-bytes')
        self.assertEqual(len(self.store.windows(new_ip)), 1)
        self.assertEqual(self.store.find_ip_by_mac('aa:bb:cc:dd:ee:70'), new_ip)

    def test_ambiguous_mac_collision_refused(self):
        self.g.register('192.168.50.80', 'a', ['192.168.50.1'], 'iot-camera',
                        mac='01:02:03:04:05:06')
        self.g.register('192.168.50.81', 'b', ['192.168.50.1'], 'iot-camera',
                        mac='01:02:03:04:05:07')
        with self.assertRaises(ValueError):
            # Rebind MAC of A onto B's IP without a free target — must not merge.
            self.g.register('192.168.50.81', 'a', ['192.168.50.1'], 'iot-camera',
                            mac='01:02:03:04:05:06')


class EnforcementAuditTests(unittest.TestCase):
    def test_requested_versus_verified_and_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / 'enf.sqlite')
            store = Storage(path, 'simulation')
            policy = VerifiedPolicy()
            g = Gateway(store, policy)
            ip = g.register('192.168.50.90', 'cam', ['192.168.50.1'], 'iot-camera')
            d = store.devices()[ip]
            self.assertEqual(d['enforcement_state'], 'verified')
            self.assertEqual(d['verified_tier'], 'CAUTIOUS')
            self.assertEqual(d['requested_tier'], 'CAUTIOUS')
            self.assertIsNone(d.get('last_enforcement_error'))

            d['desired_tier'] = 'TRUSTED'
            with store.transaction():
                store.save(d)
            g.reconcile()
            d2 = store.devices()[ip]
            self.assertEqual(d2['applied_tier'], 'TRUSTED')
            self.assertEqual(d2['verified_tier'], 'TRUSTED')
            rows = store.enforcement(ip=ip)
            self.assertTrue(any(r['action'] == 'tier_changed' and r['result'] == 'verified'
                                for r in rows))
            self.assertTrue(any(r['action'] == 'policy_requested' for r in rows))

            d2['desired_tier'] = 'QUARANTINE'
            with store.transaction():
                store.save(d2)
            policy.fail = True
            with self.assertRaises(PolicyError):
                g.reconcile()
            failed = store.devices()[ip]
            self.assertEqual(failed['desired_tier'], 'QUARANTINE')
            self.assertEqual(failed['applied_tier'], 'TRUSTED')
            self.assertEqual(failed['verified_tier'], 'TRUSTED')
            self.assertEqual(failed['enforcement_state'], 'failed')
            self.assertTrue(failed.get('last_enforcement_error'))
            self.assertTrue(any(r['result'] == 'failed' for r in store.enforcement(ip=ip)))
            store.close()

    def test_unverified_apply_does_not_advance_applied(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / 'unv.sqlite')
            store = Storage(path, 'simulation')
            policy = VerifiedPolicy()
            g = Gateway(store, policy)
            ip = g.register('192.168.50.91', 'cam', ['192.168.50.1'], 'iot-camera')
            d = store.devices()[ip]
            d['desired_tier'] = 'TRUSTED'
            with store.transaction():
                store.save(d)
            policy.verify = False
            with self.assertRaises(PolicyError):
                g.reconcile()
            live = store.devices()[ip]
            self.assertEqual(live['applied_tier'], 'CAUTIOUS')
            self.assertNotEqual(live.get('verified_tier'), 'TRUSTED')
            self.assertEqual(live['enforcement_state'], 'failed')
            store.close()


class AuthAndApiHardeningTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / 'api.sqlite'
        self.storage = Storage(str(self.db), 'simulation')
        self.gateway = Gateway(self.storage, VerifiedPolicy())
        self.server = LocalServer(('127.0.0.1', 0), self.gateway, 't' * 24, 'simulation')
        import os
        from trustedge import phase1_auth
        os.environ['TRUSTEDGE_ADMIN_PASSWORD'] = 'admin-pass-123456'
        phase1_auth.ensure_seed_users(self.storage)
        self.secret = phase1_auth.jwt_secret(self.server.token)
        self.token = phase1_auth.make_token('admin', 'admin', self.secret)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f'http://127.0.0.1:{self.server.server_port}'

    def tearDown(self):
        self.server.shutdown()
        self.thread.join(timeout=5)
        self.server.server_close()
        self.storage.close()
        self.tmp.cleanup()

    def _p1(self, path, method='GET', body=None, token=None):
        headers = {'Content-Type': 'application/json'}
        if token is not None:
            headers['Authorization'] = f'Bearer {token}'
        data = json.dumps(body).encode() if body is not None else None
        req = Request(self.base + '/p1' + path, method=method, data=data, headers=headers)
        try:
            with urlopen(req, timeout=10) as resp:
                return resp.status, json.loads(resp.read())
        except HTTPError as exc:
            return exc.code, json.loads(exc.read())

    def test_login_refresh_and_unauthorized(self):
        code, payload = self._p1('/auth/login', 'POST',
                                 {'username': 'admin', 'password': 'admin-pass-123456'})
        self.assertEqual(code, 200)
        token = payload['data']['token']
        code, refreshed = self._p1('/auth/refresh', 'POST', {}, token=token)
        self.assertEqual(code, 200)
        self.assertTrue(refreshed['data']['token'])
        code, _ = self._p1('/devices', token=None)
        self.assertEqual(code, 401)
        code, _ = self._p1('/devices', token='not.a.jwt')
        self.assertEqual(code, 401)

    def test_malformed_json_and_dashboard_consistency(self):
        req = Request(
            self.base + '/p1/devices', method='POST', data=b'{not-json',
            headers={'Authorization': f'Bearer {self.token}',
                     'Content-Type': 'application/json'})
        with self.assertRaises(HTTPError) as ctx:
            urlopen(req, timeout=10)
        self.assertEqual(ctx.exception.code, 400)

        code, payload = self._p1(
            '/devices', 'POST',
            {'ip': '192.168.50.100', 'name': 'dash-cam', 'type': 'iot-camera',
             'dst': '192.168.50.1', 'mac': 'de:ad:be:ef:00:01'},
            token=self.token)
        self.assertEqual(code, 201)
        view = payload['data']
        self.assertEqual(view['mac'], 'de:ad:be:ef:00:01')
        self.assertEqual(view['enforcement_state'], 'verified')
        self.assertEqual(view['ip'], '192.168.50.100')

        code, status = self._p1('/status')
        self.assertEqual(code, 200)
        self.assertEqual(status['data'].get('cloud_telemetry'), 'disabled')
        self.assertNotIn('database', status['data'])

        code, diag = self._p1('/diagnostics', token=self.token)
        self.assertEqual(code, 200)
        self.assertEqual(diag['data']['database']['integrity'], 'ok')
        self.assertEqual(diag['data']['database']['schema_version'], str(SCHEMA_VERSION))


class RetentionAndBackupTests(unittest.TestCase):
    def test_retention_prefers_noise_over_security_history(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / 'ret.sqlite')
            store = Storage(path, 'simulation')
            with store.transaction():
                store.save(new_device('192.168.50.110', 'cam', ['192.168.50.1'], 'iot-camera'))
                for i in range(EVENTS_TOTAL + 50):
                    store.event(action='window', ip='192.168.50.110', i=i)
                store.event(action='tier_changed', ip='192.168.50.110',
                            previous='CAUTIOUS', tier='TRUSTED', trust=0.9)
            events = store.events(actions=('tier_changed',), limit=10)
            self.assertEqual(events[0]['action'], 'tier_changed')
            self.assertLessEqual(store.counts()['events'], EVENTS_TOTAL)
            store.close()

    def test_backup_restore_into_separate_database(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = str(root / 'live-copy.sqlite')
            bak = str(root / 'backup.sqlite')
            restored = str(root / 'restored.sqlite')
            store = Storage(src, 'simulation')
            g = Gateway(store, VerifiedPolicy())
            ip = g.register('192.168.50.120', 'cam', ['192.168.50.1'], 'iot-camera',
                            mac='12:34:56:78:9a:bc')
            with store.transaction():
                store.save_model(ip, b'bundle')
                store.record_window(ip, trust=0.7, score=0.3, reason='ok')
            counts = store.counts()
            store.checkpoint('PASSIVE')
            meta = backup_sqlite(src, bak)
            self.assertTrue(meta['ok'])
            self.assertEqual(meta['counts']['devices'], counts['devices'])
            out = restore_into(bak, restored, expected_mode='simulation')
            self.assertTrue(out['ok'])
            check = validate_sqlite(restored)
            self.assertEqual(check['counts']['devices'], counts['devices'])
            self.assertEqual(check['counts']['models'], counts['models'])
            again = Storage(restored, 'simulation')
            self.assertEqual(again.devices()[ip]['mac'], '12:34:56:78:9a:bc')
            self.assertEqual(again.model(ip), b'bundle')
            again.close()
            store.close()
            with self.assertRaises(ValueError):
                restore_into(bak, bak)

    def test_persistence_after_application_restart(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / 'restart.sqlite')
            store = Storage(path, 'simulation')
            g = Gateway(store, VerifiedPolicy())
            ip = g.register('192.168.50.130', 'cam', ['192.168.50.1'], 'iot-camera',
                            mac='13:00:00:00:00:01')
            d = store.devices()[ip]
            d['desired_tier'] = 'TRUSTED'
            with store.transaction():
                store.save(d)
            g.reconcile()
            device_id = store.devices()[ip]['device_id']
            store.close()

            store2 = Storage(path, 'simulation')
            g2 = Gateway(store2, VerifiedPolicy())
            g2.reconcile()
            restored = store2.devices()[ip]
            self.assertEqual(restored['device_id'], device_id)
            self.assertEqual(restored['applied_tier'], 'TRUSTED')
            self.assertEqual(restored['verified_tier'], 'TRUSTED')
            self.assertEqual(restored['mac'], '13:00:00:00:00:01')
            self.assertTrue(g2.status()['ready'])
            store2.close()


class NormalizeMacTests(unittest.TestCase):
    def test_normalize_mac(self):
        self.assertEqual(normalize_mac('AA-BB-CC-DD-EE-FF'), 'aa:bb:cc:dd:ee:ff')
        self.assertEqual(normalize_mac('aabbccddeeff'), 'aa:bb:cc:dd:ee:ff')
        self.assertIsNone(normalize_mac(None))
        self.assertIsNone(normalize_mac(''))
        with self.assertRaises(ValueError):
            normalize_mac('not-a-mac')


class DeviceViewEnforcementFieldsTests(unittest.TestCase):
    def test_view_exposes_requested_verified(self):
        d = new_device('192.168.50.140', 'x', device_type='iot-camera', mac='aa:bb:cc:dd:ee:ff')
        d['requested_tier'] = 'CAUTIOUS'
        d['verified_tier'] = 'CAUTIOUS'
        d['enforcement_state'] = 'verified'
        view = device_view(d)
        self.assertEqual(view['requested_tier'], 'CAUTIOUS')
        self.assertEqual(view['verified_tier'], 'CAUTIOUS')
        self.assertEqual(view['enforcement_state'], 'verified')
        self.assertEqual(view['device_id'], d['device_id'])


if __name__ == '__main__':
    unittest.main()
