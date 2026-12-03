"""Recursive audit-log secret redaction security tests (canary-based)."""
from __future__ import annotations

import copy
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from trustedge.phase1_auth import hash_password, jwt_secret, make_token
from trustedge.phase1_compat import (
    build_audit_log_rows,
    handle,
    redact_audit_value,
)
from trustedge.policy import SimulationPolicy
from trustedge.registry import new_device
from trustedge.service import Gateway
from trustedge.storage import Storage

# Distinctive canaries — none may appear in any serialized audit output.
CANARY_PASSWORD = 'CANARY_PASSWORD_7f3a9c'
CANARY_TOKEN = 'CANARY_TOKEN_b2e81d'
CANARY_JWT = (
    'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.'
    'eyJzdWIiOiJjYW5hcnkiLCJyb2xlIjoiYWRtaW4ifQ.'
    'CANARY_JWT_SIG_9d4e'
)
CANARY_BEARER = 'CANARY_BEARER_44aa12'
CANARY_API_KEY = 'CANARY_APIKEY_88cc21'
CANARY_COOKIE = 'CANARY_COOKIE_sid=deadbeef'
CANARY_CONN_PASS = 'CANARY_CONNPASS_NestPass'
CANARY_URI_USER = 'CANARY_URI_USER'
CANARY_URI_PASS = 'CANARY_URI_PASS_secret'
CANARY_PEM = (
    '-----BEGIN PRIVATE KEY-----\n'
    'CANARY_PEM_PRIVATE_KEY_MATERIAL_abc123\n'
    '-----END PRIVATE KEY-----'
)
CANARY_CLIENT_SECRET = 'CANARY_CLIENT_SECRET_55ff'
BENIGN_NOTE = 'device baseline recalibrated after operator request'


def _assert_no_canaries(blob: str, cases: list[str]):
    for canary in cases:
        if canary in blob:
            raise AssertionError(f'canary leaked into output: {canary!r}')


class RecursiveRedactionUnitTests(unittest.TestCase):
    def test_nested_dicts_arrays_and_key_variants(self):
        original = {
            'Password': CANARY_PASSWORD,
            'ACCESS_TOKEN': CANARY_TOKEN,
            'X-Api-Key': CANARY_API_KEY,
            'Authorization': f'Bearer {CANARY_BEARER}',
            'set-cookie': CANARY_COOKIE,
            'private_key': CANARY_PEM,
            'connection_string': f'Server=db;Password={CANARY_CONN_PASS};',
            'database_url': f'postgresql://{CANARY_URI_USER}:{CANARY_URI_PASS}@db/trustedge',
            'client_secret': CANARY_CLIENT_SECRET,
            'jwt': CANARY_JWT,
            'note': BENIGN_NOTE,
            'nested': {
                'password': CANARY_PASSWORD,
                'token': CANARY_TOKEN,
                'headers': {
                    'Authorization': f'Bearer {CANARY_BEARER}',
                    'Cookie': CANARY_COOKIE,
                    'X-Api-Key': CANARY_API_KEY,
                },
                'items': [
                    {'api-key': CANARY_API_KEY, 'ok': True},
                    {'blob': CANARY_PEM},
                ],
                'safe': 'visible-ok',
            },
            'message': f'auth failed Bearer {CANARY_BEARER} and Password={CANARY_CONN_PASS}',
        }
        snapshot = copy.deepcopy(original)
        redacted = redact_audit_value(original)
        blob = json.dumps(redacted)
        _assert_no_canaries(blob, [
            CANARY_PASSWORD, CANARY_TOKEN, CANARY_JWT, CANARY_BEARER, CANARY_API_KEY,
            CANARY_COOKIE, CANARY_CONN_PASS, CANARY_URI_USER, CANARY_URI_PASS,
            CANARY_PEM, 'CANARY_PEM_PRIVATE_KEY_MATERIAL_abc123', CANARY_CLIENT_SECRET,
        ])
        self.assertEqual(redacted.get('note'), BENIGN_NOTE)
        self.assertEqual(redacted['nested']['safe'], 'visible-ok')
        self.assertNotIn('password', redacted)
        self.assertNotIn('Password', redacted)
        self.assertNotIn('private_key', redacted)
        self.assertNotIn('connection_string', redacted)
        self.assertNotIn('password', redacted['nested'])
        self.assertNotIn('Authorization', redacted['nested'].get('headers', {}))
        self.assertNotIn('Cookie', redacted['nested'].get('headers', {}))
        self.assertNotIn('X-Api-Key', redacted['nested'].get('headers', {}))
        # Original must be unmodified.
        self.assertEqual(original, snapshot)
        self.assertEqual(original['Password'], CANARY_PASSWORD)
        self.assertIn(CANARY_PEM, original['nested']['items'][1]['blob'])

    def test_pem_under_unexpected_key_is_scrubbed(self):
        out = redact_audit_value({'operator_blob': CANARY_PEM, 'ip': '192.168.50.10'})
        blob = json.dumps(out)
        self.assertNotIn('CANARY_PEM_PRIVATE_KEY_MATERIAL_abc123', blob)
        self.assertEqual(out['ip'], '192.168.50.10')


class AuditLogApiRedactionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        path = str(Path(self.tmp.name) / 'redact.sqlite')
        self.storage = Storage(path, 'simulation')
        with self.storage.transaction():
            self.storage.create_user('admin', hash_password('redact-admin-pass1'), 'admin')
            self.storage.create_user('viewer', hash_password('redact-viewer-pass'), 'viewer')
            self.storage.create_user('operator', hash_password('redact-operator-p'), 'operator')
            self.storage.save(new_device('192.168.50.10', 'cam', ['192.168.50.1'], 'iot-camera'))
            # Persist a noisy event; redaction must not rewrite storage rows.
            self.storage.event(
                action='device_updated',
                ip='192.168.50.10',
                actor='operator',
                role='operator',
                note=BENIGN_NOTE,
                password=CANARY_PASSWORD,
                nested={
                    'token': CANARY_TOKEN,
                    'headers': {
                        'Authorization': f'Bearer {CANARY_BEARER}',
                        'Cookie': CANARY_COOKIE,
                        'X-Api-Key': CANARY_API_KEY,
                    },
                },
                connection_string=f'Server=.;Password={CANARY_CONN_PASS}',
                private_key=CANARY_PEM,
                database_url=f'postgresql://{CANARY_URI_USER}:{CANARY_URI_PASS}@db/x',
                jwt=CANARY_JWT,
            )
        self.gateway = Gateway(self.storage, SimulationPolicy())
        self.server = SimpleNamespace(
            gateway=self.gateway, mode='simulation', topology={},
            token='redact-accept-gateway-token',
        )

    def tearDown(self):
        self.storage.close()
        self.tmp.cleanup()

    def _token(self, username, role):
        return make_token(username, role, jwt_secret(self.server.token))

    def test_api_response_contains_no_canaries_and_preserves_device_ip(self):
        code, body = handle(
            self.server, 'GET', '/audit-log', {'n': ['20']}, {}, self._token('operator', 'operator'))
        self.assertEqual(code, 200)
        blob = json.dumps(body)
        _assert_no_canaries(blob, [
            CANARY_PASSWORD, CANARY_TOKEN, CANARY_JWT, CANARY_BEARER, CANARY_API_KEY,
            CANARY_COOKIE, CANARY_CONN_PASS, CANARY_URI_USER, CANARY_URI_PASS,
            'CANARY_PEM_PRIVATE_KEY_MATERIAL_abc123', CANARY_PEM,
        ])
        row = next(r for r in body['data'] if r.get('raw_action') == 'device_updated')
        self.assertEqual(row['device_ip'], '192.168.50.10')
        self.assertEqual(row['ip_addr'], '192.168.50.10')
        self.assertNotEqual(row['device_ip'], '192.168.50.1')
        self.assertIn(BENIGN_NOTE, row['detail'])

        # Stored history unchanged (raw canaries still on disk event payload).
        stored = self.storage.events(actions=('device_updated',), limit=5)[0]
        self.assertEqual(stored.get('password'), CANARY_PASSWORD)
        self.assertEqual(stored.get('private_key'), CANARY_PEM)

    def test_viewer_still_forbidden(self):
        code, _ = handle(
            self.server, 'GET', '/audit-log', {'n': ['10']}, {}, self._token('viewer', 'viewer'))
        self.assertEqual(code, 403)

    def test_build_rows_nested_canaries(self):
        rows = build_audit_log_rows([{
            'id': 3,
            'timestamp': '2026-11-11T00:00:00Z',
            'action': 'device_updated',
            'ip': '192.168.50.10',
            'note': BENIGN_NOTE,
            'nested': {
                'Password': CANARY_PASSWORD,
                'headers': {'Authorization': f'Bearer {CANARY_BEARER}'},
            },
            'extra': f'uri=postgresql://{CANARY_URI_USER}:{CANARY_URI_PASS}@h/db',
        }], device_names={'192.168.50.10': 'cam'})
        blob = json.dumps(rows)
        _assert_no_canaries(blob, [
            CANARY_PASSWORD, CANARY_BEARER, CANARY_URI_USER, CANARY_URI_PASS,
        ])
        self.assertEqual(rows[0]['device_name'], 'cam')


if __name__ == '__main__':
    unittest.main()
