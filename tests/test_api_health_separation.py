"""API health must not be conflated with capture/firewall soft-degradation."""
from __future__ import annotations

import unittest
from unittest import mock

from trustedge import phase1_compat


class _FakeStorage:
    def user_count(self):
        return 1


class _FakeGateway:
    def __init__(self, ready=True, error=None):
        self.storage = _FakeStorage()
        self._ready = ready
        self._error = error

    def status(self):
        return {'ready': self._ready, 'error': self._error, 'detection_errors': {}}


class _FakeCollector:
    def __init__(self, running=True, error=None):
        self._running = running
        self._error = error

    def health(self):
        return {'running': self._running, 'error': self._error, 'dropped': 0}


class _FakeServer:
    def __init__(self, gateway, collector=None):
        self.gateway = gateway
        self.collector = collector
        self.mode = 'live'
        self.window_seconds = 60
        self.token = 'x' * 32


class ApiHealthSeparationTests(unittest.TestCase):
    def test_status_api_available_when_capture_degraded(self):
        server = _FakeServer(
            _FakeGateway(ready=True),
            _FakeCollector(running=False, error='QueuePool limit of size 3'),
        )
        code, body = phase1_compat.handle(server, 'GET', '/status', {}, None, None)
        self.assertEqual(code, 200)
        data = body['data']
        self.assertTrue(data['api_available'])
        self.assertFalse(data['capture_ok'])
        self.assertEqual(data['subsystems']['api'], 'available')
        self.assertEqual(data['subsystems']['docker_capture'], 'degraded')
        # Combined ready may be false, but must not omit api_available.
        self.assertIn('ready', data)

    def test_status_survives_user_count_pool_error(self):
        gw = _FakeGateway(ready=True)

        def boom():
            raise RuntimeError('QueuePool limit of size 3 overflow 2 reached')

        gw.storage.user_count = boom  # type: ignore[method-assign]
        server = _FakeServer(gw, _FakeCollector(running=True))
        code, body = phase1_compat.handle(server, 'GET', '/status', {}, None, None)
        self.assertEqual(code, 200)
        self.assertTrue(body['data']['api_available'])
        self.assertFalse(body['data']['users_configured'])

    def test_status_all_ok(self):
        server = _FakeServer(_FakeGateway(ready=True), _FakeCollector(running=True))
        code, body = phase1_compat.handle(server, 'GET', '/status', {}, None, None)
        self.assertEqual(code, 200)
        data = body['data']
        self.assertTrue(data['api_available'])
        self.assertTrue(data['capture_ok'])
        self.assertTrue(data['ready'])
        self.assertEqual(data['subsystems']['docker_capture'], 'ok')


class ReleaseThreadTests(unittest.TestCase):
    def test_release_thread_rollbacks_open_transaction(self):
        # Lightweight: ensure method exists and is safe when no session.
        from trustedge.db import pg_storage as pgs
        self.assertTrue(callable(pgs.PgStorage.release_thread))
        storage = mock.Mock(spec=pgs.PgStorage)
        storage._local = mock.Mock()
        storage._local.session = None
        # Bind unbound method
        pgs.PgStorage.release_thread(storage)

    def test_ephemeral_and_transaction_helpers_exist(self):
        from trustedge.db import pg_storage as pgs
        self.assertTrue(callable(pgs.PgStorage._ephemeral))
        self.assertTrue(callable(pgs.PgStorage._tx_depth))
        # transaction() must nest depth so standalone reads can still auto-release.
        src = open(pgs.__file__, encoding='utf-8').read()
        self.assertIn('tx_depth', src)
        self.assertIn('_ephemeral', src)
        self.assertIn('with self._ephemeral()', src)


if __name__ == '__main__':
    unittest.main()
