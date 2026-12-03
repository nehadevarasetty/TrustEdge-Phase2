"""Soft-Anomaly Demonstration — isolated simulation pipeline tests.

Uses real Gateway.window / Phase1Detector / trust.evaluate.
Never opens physical SQLite or physical state.
"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
import unittest
from unittest import mock
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from trustedge.api import LocalServer
from trustedge.detection import ANOMALY_THRESHOLD
from trustedge.policy import SimulationPolicy
from trustedge.service import Gateway
from trustedge.soft_anomaly_demo import (
    DEMO_IP,
    DEMO_MAC,
    FORBIDDEN_IPS,
    FORBIDDEN_MACS,
    SoftAnomalyDemoController,
    assert_not_physical_identity,
    get_controller,
)
from trustedge.storage import Storage
from trustedge.trust import DOWNGRADE_WINDOWS


GATEWAY_TOKEN = 'soft-anomaly-demo-gateway-token-xx'
ADMIN_PASSWORD = 'admin-pass-123456'
OPERATOR_PASSWORD = 'operator-pass-123'
VIEWER_PASSWORD = 'viewer-pass-12345'

PHYSICAL_DB = '/var/lib/trustedge/physical-phase1.sqlite'
PHYSICAL_STATE = '/var/lib/trustedge/physical-phase1-state.json'


def _wait_phase(ctrl, phases, timeout=30.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        st = ctrl.status()
        if st.get('phase') in phases:
            return st
        if st.get('phase') == 'failed':
            raise AssertionError(f'demo failed: {st.get("error")}')
        time.sleep(0.05)
    raise TimeoutError(f'timeout waiting for phases {phases}; last={ctrl.status()}')


class SoftAnomalyDemoUnitTests(unittest.TestCase):
    def test_demo_identity_is_not_physical(self):
        self.assertNotIn(DEMO_IP, FORBIDDEN_IPS)
        self.assertNotEqual(DEMO_IP, '192.168.10.79')
        self.assertFalse(DEMO_IP.startswith('192.168.10.'))
        self.assertTrue(DEMO_IP.startswith('172.20.'))
        self.assertNotIn(DEMO_MAC.lower(), FORBIDDEN_MACS)
        with self.assertRaises(ValueError):
            assert_not_physical_identity(ip='192.168.10.79')
        with self.assertRaises(ValueError):
            assert_not_physical_identity(mac='84:2a:fd:92:ae:91')

    def test_full_soft_path_trusted_to_cautious_with_real_scores(self):
        opened = []
        real_connect = sqlite3.connect

        def guarded_connect(path, *args, **kwargs):
            text = str(path)
            opened.append(text)
            if 'physical-phase1' in text or '/var/lib/trustedge/physical' in text:
                raise AssertionError(f'physical storage opened: {text}')
            return real_connect(path, *args, **kwargs)

        ctrl = SoftAnomalyDemoController()
        with mock.patch('sqlite3.connect', side_effect=guarded_connect):
            st = ctrl.start(actor='test', pace_sec=0.01)
            self.assertTrue(st['running'])
            self.assertEqual(st['storage_mode'], 'simulation')
            final = _wait_phase(ctrl, {'complete'}, timeout=45.0)

        self.assertEqual(final['phase'], 'complete')
        self.assertEqual(final['initial_tier'], 'TRUSTED')
        self.assertEqual(final['final_tier'], 'CAUTIOUS')
        self.assertTrue(final['simulated'])
        self.assertEqual(final['observation_context'], 'docker_simulation')
        self.assertEqual(final['device']['ip'], DEMO_IP)
        self.assertEqual(final['policy'], 'SimulationPolicy')
        self.assertEqual(final['storage_path'], ':memory:')

        windows = final['windows']
        self.assertEqual(len(windows), DOWNGRADE_WINDOWS)
        # qualifying_count is 1..3; post-evaluate anomaly_streak resets to 0 on downgrade.
        self.assertEqual(
            [w['qualifying_count'] for w in windows],
            list(range(1, DOWNGRADE_WINDOWS + 1)))
        # Per-window post-evaluate streak still resets on downgrade…
        self.assertEqual(windows[-1]['anomaly_streak'], 0)
        # …but completed status preserves qualifying 3/3 for the UI.
        self.assertEqual(final['anomaly_streak'], DOWNGRADE_WINDOWS)
        self.assertTrue(final.get('success'))
        for w in windows:
            self.assertFalse(w['hard'])
            self.assertGreaterEqual(w['score'], ANOMALY_THRESHOLD)
            self.assertEqual(w['observation_context'], 'docker_simulation')
        # Exactly one transition event payload.
        tr = final['transition']
        self.assertIsNotNone(tr)
        self.assertEqual(tr['old_tier'], 'TRUSTED')
        self.assertEqual(tr['new_tier'], 'CAUTIOUS')
        self.assertTrue(tr['simulated'])
        # Third window is the transition moment.
        self.assertEqual(windows[-1]['tier'], 'CAUTIOUS')
        self.assertEqual(windows[0]['tier'], 'TRUSTED')
        self.assertEqual(windows[1]['tier'], 'TRUSTED')

        # Deep-copy status: mutating the returned payload must not alter controller state.
        final['windows'].append({'poison': True})
        again = ctrl.status()
        self.assertEqual(len(again['windows']), DOWNGRADE_WINDOWS)

        # No physical paths among sqlite opens (only :memory: / empty).
        for path in opened:
            self.assertNotIn('physical-phase1', path)
            self.assertNotIn(PHYSICAL_DB, path)

    def test_duplicate_start_rejected_while_running(self):
        ctrl = SoftAnomalyDemoController()
        ctrl.start(actor='a', pace_sec=0.01)
        with self.assertRaises(RuntimeError):
            ctrl.start(actor='b', pace_sec=0.01)
        _wait_phase(ctrl, {'complete', 'failed'}, timeout=45.0)

    def test_midband_and_normal_do_not_advance_via_pipeline_contract(self):
        """Guardrail: mid-band freezes / normal resets — use production evaluate."""
        from trustedge.trust import evaluate

        device = {
            'desired_tier': 'TRUSTED',
            'trust': 0.95,
            'anomaly_streak': 2,
            'normal_streak': 0,
            'streak': 2,
            'candidate': 'anomaly',
            'learning': False,
        }
        # Mid-band: freeze streaks.
        evaluate(device, 0.60, False, False, 0.70)
        self.assertEqual(device['anomaly_streak'], 2)
        # Normal: reset anomaly streak.
        evaluate(device, 0.20, False, False, 0.70)
        self.assertEqual(device['anomaly_streak'], 0)

    def test_hard_rule_excluded_from_soft_demo_fixture(self):
        from trustedge.simulation import fixture, soft_anomaly_burst
        import itertools
        import trustedge.simulation as simulation

        store = Storage(':memory:', 'simulation')
        g = Gateway(store, SimulationPolicy())
        g.register(DEMO_IP, 'demo', ['192.0.2.10'], 'laptop')
        simulation._SEQ = itertools.count(0)
        for _ in range(50):
            g.window(DEMO_IP, fixture(DEMO_IP, vary=True), 60)
        for _ in range(15):
            g.window(DEMO_IP, fixture(DEMO_IP, vary=False), 60)
        g.window(DEMO_IP, soft_anomaly_burst(DEMO_IP), 60)
        w = store.windows(DEMO_IP, 1)[0]
        self.assertFalse(w['hard'])
        self.assertIsNotNone(w['score'])
        self.assertGreaterEqual(w['score'], ANOMALY_THRESHOLD)
        store.close()


class SoftAnomalyDemoApiTests(unittest.TestCase):
    def setUp(self):
        os.environ['TRUSTEDGE_ADMIN_PASSWORD'] = ADMIN_PASSWORD
        os.environ['TRUSTEDGE_OPERATOR_PASSWORD'] = OPERATOR_PASSWORD
        os.environ['TRUSTEDGE_VIEWER_PASSWORD'] = VIEWER_PASSWORD
        os.environ.pop('TRUSTEDGE_JWT_SECRET', None)
        self.store = Storage(':memory:', 'simulation')
        self.g = Gateway(self.store, SimulationPolicy())
        self.g.reconcile()
        self.server = LocalServer(('127.0.0.1', 0), self.g, GATEWAY_TOKEN, 'simulation')
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f'http://127.0.0.1:{self.server.server_port}'

    def tearDown(self):
        ctrl = get_controller(self.server)
        # Wait if a demo is mid-flight so :memory: cleanup is orderly.
        deadline = time.time() + 45
        while ctrl.status().get('running') and time.time() < deadline:
            time.sleep(0.05)
        try:
            ctrl.reset()
        except RuntimeError:
            pass
        self.server.shutdown()
        self.thread.join(timeout=5)
        self.server.server_close()
        self.store.close()
        for key in ('TRUSTEDGE_ADMIN_PASSWORD', 'TRUSTEDGE_OPERATOR_PASSWORD',
                    'TRUSTEDGE_VIEWER_PASSWORD', 'TRUSTEDGE_JWT_SECRET'):
            os.environ.pop(key, None)

    def call(self, path, method='GET', body=None, token=None, timeout=30):
        headers = {'Content-Type': 'application/json'}
        if token:
            headers['Authorization'] = 'Bearer ' + token
        data = None if body is None else json.dumps(body).encode()
        req = Request(self.base + path, method=method, data=data, headers=headers)
        with urlopen(req, timeout=timeout) as response:
            return response.status, json.loads(response.read())

    def login(self, username, password):
        code, payload = self.call('/p1/auth/login', 'POST',
                                  {'username': username, 'password': password})
        self.assertEqual(code, 200)
        return payload['data']['token']

    def test_api_start_complete_and_isolation_labels(self):
        token = self.login('operator', OPERATOR_PASSWORD)
        # Main server storage must remain empty of demo device.
        self.assertNotIn(DEMO_IP, self.g.storage.devices())

        code, payload = self.call(
            '/p1/demo/soft-anomaly', 'POST',
            {'pace_sec': 0.01, 'observation_context': 'docker_simulation'},
            token=token)
        self.assertEqual(code, 200)
        self.assertEqual(payload['data']['phase'], 'preparing')

        # Concurrent start → 409
        with self.assertRaises(HTTPError) as conflict:
            self.call(
                '/p1/demo/soft-anomaly', 'POST',
                {'pace_sec': 0.01, 'observation_context': 'docker_simulation'},
                token=token)
        self.assertEqual(conflict.exception.code, 409)
        conflict.exception.close()

        # Poll to completion
        deadline = time.time() + 45
        last = None
        while time.time() < deadline:
            _, last = self.call('/p1/demo/soft-anomaly', token=token)
            phase = last['data']['phase']
            if phase in ('complete', 'failed'):
                break
            time.sleep(0.05)
        self.assertIsNotNone(last)
        self.assertEqual(last['data']['phase'], 'complete', last['data'].get('error'))
        self.assertTrue(last['data'].get('success'))
        self.assertEqual(last['data']['final_tier'], 'CAUTIOUS')
        self.assertEqual(last['data']['anomaly_streak'], DOWNGRADE_WINDOWS)
        self.assertEqual(len(last['data']['windows']), DOWNGRADE_WINDOWS)
        self.assertTrue(last['data']['physical_isolation'])
        self.assertEqual(last['data']['storage_path'], ':memory:')

        # Lab gateway storage still does not contain the demo device.
        self.assertNotIn(DEMO_IP, self.g.storage.devices())

        code, reset = self.call(
            '/p1/demo/soft-anomaly/reset', 'POST',
            {'observation_context': 'docker_simulation'}, token=token)
        self.assertEqual(code, 200)
        self.assertEqual(reset['data']['phase'], 'idle')

    def test_post_start_rejected_in_physical_context(self):
        token = self.login('operator', OPERATOR_PASSWORD)
        with self.assertRaises(HTTPError) as denied:
            self.call(
                '/p1/demo/soft-anomaly', 'POST',
                {'observation_context': 'physical_observation', 'pace_sec': 0.01},
                token=token)
        self.assertEqual(denied.exception.code, 403)
        denied.exception.close()

    def test_post_reset_rejected_in_physical_context(self):
        token = self.login('operator', OPERATOR_PASSWORD)
        with self.assertRaises(HTTPError) as denied:
            self.call(
                '/p1/demo/soft-anomaly/reset', 'POST',
                {'observation_context': 'physical_observation'},
                token=token)
        self.assertEqual(denied.exception.code, 403)
        denied.exception.close()

    def test_missing_or_invalid_context_rejected(self):
        token = self.login('operator', OPERATOR_PASSWORD)
        with self.assertRaises(HTTPError) as missing:
            self.call('/p1/demo/soft-anomaly', 'POST', {'pace_sec': 0.01}, token=token)
        self.assertEqual(missing.exception.code, 400)
        missing.exception.close()
        with self.assertRaises(HTTPError) as invalid:
            self.call(
                '/p1/demo/soft-anomaly', 'POST',
                {'observation_context': 'not_a_real_mode'}, token=token)
        self.assertEqual(invalid.exception.code, 400)
        invalid.exception.close()
        with self.assertRaises(HTTPError) as missing_reset:
            self.call('/p1/demo/soft-anomaly/reset', 'POST', {}, token=token)
        self.assertEqual(missing_reset.exception.code, 400)
        missing_reset.exception.close()

    def test_docker_simulation_context_accepted(self):
        token = self.login('operator', OPERATOR_PASSWORD)
        code, payload = self.call(
            '/p1/demo/soft-anomaly', 'POST',
            {'observation_context': 'docker_simulation', 'pace_sec': 0.01},
            token=token)
        self.assertEqual(code, 200)
        self.assertIn(payload['data']['phase'], ('preparing', 'trusted_ready',
                                                 'injecting_soft_anomalies', 'complete'))
        # Wait so tearDown reset is allowed.
        deadline = time.time() + 45
        while time.time() < deadline:
            _, last = self.call('/p1/demo/soft-anomaly', token=token)
            if last['data']['phase'] in ('complete', 'failed'):
                break
            time.sleep(0.05)

    def test_viewer_cannot_start(self):
        token = self.login('viewer', VIEWER_PASSWORD)
        with self.assertRaises(HTTPError) as forbidden:
            self.call(
                '/p1/demo/soft-anomaly', 'POST',
                {'observation_context': 'docker_simulation'}, token=token)
        self.assertEqual(forbidden.exception.code, 403)
        forbidden.exception.close()

    def test_failed_run_clears_success_markers(self):
        ctrl = SoftAnomalyDemoController()
        # Force failure after start by patching Storage to raise.
        with mock.patch(
                'trustedge.soft_anomaly_demo.Storage',
                side_effect=RuntimeError('boom')):
            ctrl.start(actor='x', pace_sec=0.01)
            st = _wait_phase(ctrl, {'failed'}, timeout=5.0)
        self.assertEqual(st['phase'], 'failed')
        self.assertFalse(st.get('success'))
        self.assertIsNone(st.get('transition'))
        self.assertIsNone(st.get('final_tier'))
        self.assertTrue(str(st.get('error') or '').startswith('FAILED:'))


if __name__ == '__main__':
    unittest.main()
