"""Expandable audit-log API fields + authorization."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from trustedge.phase1_auth import hash_password, jwt_secret, make_token
from trustedge.phase1_compat import build_audit_log_rows, handle
from trustedge.policy import SimulationPolicy
from trustedge.registry import new_device
from trustedge.service import Gateway
from trustedge.storage import Storage


class AuditLogDetailTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        path = str(Path(self.tmp.name) / 'lab.sqlite')
        self.storage = Storage(path, 'simulation')
        with self.storage.transaction():
            self.storage.create_user('admin', hash_password('audit-admin-pass1'), 'admin')
            self.storage.create_user('viewer', hash_password('audit-viewer-pass'), 'viewer')
            self.storage.create_user('operator', hash_password('audit-operator-p'), 'operator')
            device = new_device('192.168.50.10', 'cam', ['192.168.50.1'], 'iot-camera')
            self.storage.save(device)
            self.storage.event(
                action='tier_changed', ip='192.168.50.10', previous='CAUTIOUS',
                tier='QUARANTINE', trust=0.22, reason='anomaly_streak',
                actor='operator', role='operator',
            )
            self.storage.record_enforcement(
                action='tier_changed', result='verified', ip='192.168.50.10',
                desired_tier='QUARANTINE', applied_tier='QUARANTINE',
                rule_id='inet trustedge',
                detail={'previous': 'CAUTIOUS'},
            )
            self.storage.event(
                action='attack_simulation_started', ip='192.168.50.10',
                actor='operator', role='operator', type='syn_flood',
            )
        self.gateway = Gateway(self.storage, SimulationPolicy())
        self.server = SimpleNamespace(
            gateway=self.gateway,
            mode='simulation',
            topology={},
            token='audit-detail-gateway-token',
        )

    def tearDown(self):
        self.storage.close()
        self.tmp.cleanup()

    def _token(self, username, role):
        return make_token(username, role, jwt_secret(self.server.token))

    def test_build_audit_rows_structured_fields_and_device_ip(self):
        events = self.storage.events(actions=('tier_changed',), limit=10)
        enf = self.storage.enforcement(limit=10)
        rows = build_audit_log_rows(
            events,
            device_names={'192.168.50.10': 'cam'},
            enforcement_rows=enf,
        )
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row['device_ip'], '192.168.50.10')
        self.assertEqual(row['device_name'], 'cam')
        self.assertEqual(row['previous_trust_state'], 'CAUTIOUS')
        self.assertEqual(row['new_trust_state'], 'QUARANTINE')
        self.assertEqual(row['new_trust_score'], 0.22)
        self.assertEqual(row['source_ip'], 'Not recorded')
        self.assertEqual(row['destination_ip'], 'Not recorded')
        self.assertEqual(row['requested_enforcement'], 'QUARANTINE')
        self.assertEqual(row['applied_enforcement'], 'QUARANTINE')
        self.assertEqual(row['verification_result'], 'verified')
        self.assertNotIn('password', str(row).lower())

    def test_redacts_secret_metadata_keys(self):
        rows = build_audit_log_rows([{
            'id': 9,
            'timestamp': '2026-11-11T00:00:00Z',
            'action': 'device_updated',
            'ip': '192.168.50.10',
            'password': 'should-not-leak',
            'token': 'jwt-secret',
            'note': 'safe',
        }])
        self.assertEqual(rows[0]['metadata'].get('note'), 'safe')
        self.assertNotIn('password', rows[0]['metadata'])
        self.assertNotIn('token', rows[0]['metadata'])
        self.assertNotIn('should-not-leak', rows[0]['detail'])
        self.assertNotIn('jwt-secret', rows[0]['detail'])

    def test_audit_log_api_operator_ok_viewer_forbidden(self):
        op = self._token('operator', 'operator')
        code, body = handle(self.server, 'GET', '/audit-log', {'n': ['50']}, {}, op)
        self.assertEqual(code, 200)
        self.assertEqual(body['status'], 'ok')
        self.assertTrue(body['data'])
        tier = next(r for r in body['data'] if r.get('action') == 'TIER_CHANGED')
        self.assertEqual(tier['device_ip'], '192.168.50.10')
        self.assertEqual(tier['ip_addr'], '192.168.50.10')
        self.assertNotEqual(tier['device_ip'], '192.168.50.1')

        viewer = self._token('viewer', 'viewer')
        code_v, _body_v = handle(self.server, 'GET', '/audit-log', {'n': ['50']}, {}, viewer)
        self.assertEqual(code_v, 403)

    def test_public_status_ready_without_auth(self):
        code, body = handle(self.server, 'GET', '/status', {}, {}, None)
        self.assertEqual(code, 200)
        self.assertEqual(body['status'], 'ok')
        self.assertIn('ready', body['data'])
        self.assertNotIn('database', body['data'])
        self.assertNotIn('password', str(body).lower())


class ApiHealthUiContractTests(unittest.TestCase):
    def test_html_separates_api_live_from_session(self):
        html = Path('trustedge/static/phase1.html').read_text(encoding='utf-8')
        self.assertIn("fetch(API + '/status'", html)
        self.assertIn("'API LIVE'", html)
        self.assertIn("'API OFFLINE'", html)
        self.assertIn("'API DEGRADED'", html)
        self.assertIn('session-status', html)
        # Session expiry must not be written into the API status label.
        self.assertNotIn("_setApiUi('warn', 'Session expired'", html)
        self.assertNotIn("_setApiUi('warn', reason", html)


if __name__ == '__main__':
    unittest.main()
