"""Full tier-transition demonstration — soft, hard, lift, recovery."""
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
from trustedge.storage import Storage
from trustedge.tier_transition_demo import (
    DEMO_IP,
    DEMO_MAC,
    FORBIDDEN_IPS,
    HARD_DEMO_TYPES,
    TierTransitionDemoController,
    get_controller,
)
from trustedge.trust import DOWNGRADE_WINDOWS, UPGRADE_WINDOWS


GATEWAY_TOKEN = 'tier-transition-demo-gateway-token'
ADMIN_PASSWORD = 'admin-pass-123456'
OPERATOR_PASSWORD = 'operator-pass-123'
VIEWER_PASSWORD = 'viewer-pass-12345'


def _wait(ctrl, phases, timeout=60.0, *, require_finished=False, after_ts=None):
    deadline = time.time() + timeout
    while time.time() < deadline:
        st = ctrl.status()
        if st.get('phase') == 'failed':
            raise AssertionError(f'demo failed: {st.get("error")}')
        if st.get('phase') in phases:
            if require_finished and not st.get('finished_at'):
                time.sleep(0.05)
                continue
            if after_ts is not None and (st.get('finished_at') or 0) <= after_ts:
                time.sleep(0.05)
                continue
            return st
        time.sleep(0.05)
    raise TimeoutError(f'timeout waiting for {phases}; last={ctrl.status()}')


class TierTransitionDemoUnitTests(unittest.TestCase):
    def test_identity_isolated_from_physical(self):
        self.assertNotIn(DEMO_IP, FORBIDDEN_IPS)
        self.assertTrue(DEMO_IP.startswith('172.20.'))
        self.assertNotEqual(DEMO_MAC.lower(), '84:2a:fd:92:ae:91')

    def test_soft_path_trusted_cautious_quarantine(self):
        opened = []
        real_connect = sqlite3.connect

        def guarded(path, *a, **k):
            opened.append(str(path))
            if 'physical-phase1' in str(path):
                raise AssertionError(f'physical open: {path}')
            return real_connect(path, *a, **k)

        ctrl = TierTransitionDemoController()
        with mock.patch('sqlite3.connect', side_effect=guarded):
            ctrl.start('soft_path', actor='test', pace_sec=0.01)
            st = _wait(ctrl, {'complete'}, timeout=60)

        self.assertTrue(st['success'])
        self.assertEqual(st['final_tier'], 'QUARANTINE')
        self.assertTrue(st['simulated'])
        self.assertEqual(st['storage_path'], ':memory:')
        self.assertFalse(st['enforcement']['applied'])
        self.assertFalse(st['enforcement']['physical_live'])
        tiers = [(t['old_tier'], t['new_tier']) for t in st['transitions']]
        self.assertIn(('TRUSTED', 'CAUTIOUS'), tiers)
        self.assertIn(('CAUTIOUS', 'QUARANTINE'), tiers)
        soft = [w for w in st['windows'] if w['kind'] == 'soft_anomaly']
        self.assertGreaterEqual(len(soft), DOWNGRADE_WINDOWS * 2)
        for w in soft:
            self.assertFalse(w['hard'])
            self.assertGreaterEqual(w['score'], ANOMALY_THRESHOLD)
        for path in opened:
            self.assertNotIn('physical-phase1', path)

    def test_hard_rules_immediate_quarantine(self):
        for kind in HARD_DEMO_TYPES:
            ctrl = TierTransitionDemoController()
            ctrl.start('hard_path', actor='t', pace_sec=0.01, hard_type=kind)
            st = _wait(ctrl, {'complete'}, timeout=60)
            self.assertEqual(st['final_tier'], 'QUARANTINE', kind)
            self.assertEqual(st['trust_score'], 0.1)
            hard_wins = [w for w in st['windows'] if w['hard']]
            self.assertEqual(len(hard_wins), 1, kind)
            self.assertIn(('TRUSTED', 'QUARANTINE'), [
                (t['old_tier'], t['new_tier']) for t in st['transitions']])

    def test_no_auto_recovery_then_lift_and_trusted(self):
        ctrl = TierTransitionDemoController()
        ctrl.start('full_soft_recovery', actor='t', pace_sec=0.01)
        st = _wait(ctrl, {'complete'}, timeout=90)
        self.assertTrue(st['success'])
        self.assertEqual(st['final_tier'], 'TRUSTED')
        events = st.get('events') or []
        self.assertTrue(any(e.get('type') == 'no_auto_recovery' for e in events))
        self.assertTrue(any(e.get('type') == 'operator_lift' for e in events))
        pairs = [(t['old_tier'], t['new_tier']) for t in st['transitions']]
        self.assertIn(('QUARANTINE', 'CAUTIOUS'), pairs)
        self.assertIn(('CAUTIOUS', 'TRUSTED'), pairs)
        clean = [w for w in st['windows'] if w['kind'] == 'clean_recovery']
        self.assertGreaterEqual(len(clean), UPGRADE_WINDOWS)

    def test_step_flow_and_reset_repeatable(self):
        ctrl = TierTransitionDemoController()
        ctrl.start('prepare', pace_sec=0.01)
        st = _wait(ctrl, {'complete'}, timeout=60, require_finished=True)
        self.assertEqual(st['final_tier'], 'TRUSTED')
        t0 = st['finished_at']

        ctrl.start('soft_to_cautious', pace_sec=0.01)
        st = _wait(ctrl, {'complete'}, timeout=30, require_finished=True, after_ts=t0)
        self.assertEqual(st['final_tier'], 'CAUTIOUS')
        t0 = st['finished_at']

        ctrl.start('soft_to_quarantine', pace_sec=0.01)
        st = _wait(ctrl, {'complete'}, timeout=30, require_finished=True, after_ts=t0)
        self.assertEqual(st['final_tier'], 'QUARANTINE')
        t0 = st['finished_at']

        ctrl.start('lift', pace_sec=0.01)
        st = _wait(ctrl, {'complete'}, timeout=15, require_finished=True, after_ts=t0)
        self.assertEqual(st['final_tier'], 'CAUTIOUS')
        t0 = st['finished_at']

        ctrl.start('recover', pace_sec=0.01)
        st = _wait(ctrl, {'complete'}, timeout=30, require_finished=True, after_ts=t0)
        self.assertEqual(st['final_tier'], 'TRUSTED')

        idle = ctrl.reset()
        self.assertEqual(idle['phase'], 'idle')
        self.assertEqual(idle['windows'], [])

        # Second full run after reset.
        ctrl.start('full_hard_recovery', pace_sec=0.01, hard_type='syn_flood')
        st = _wait(ctrl, {'complete'}, timeout=90, require_finished=True)
        self.assertEqual(st['final_tier'], 'TRUSTED')
        self.assertTrue(any(w.get('hard') for w in st['windows']))


class TierTransitionDemoApiTests(unittest.TestCase):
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
        deadline = time.time() + 90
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

    def test_api_soft_path_and_isolation(self):
        token = self.login('operator', OPERATOR_PASSWORD)
        self.assertNotIn(DEMO_IP, self.g.storage.devices())
        code, payload = self.call(
            '/p1/demo/tier-transition', 'POST',
            {'scenario': 'soft_path', 'pace_sec': 0.01,
             'observation_context': 'docker_simulation'},
            token=token)
        self.assertEqual(code, 200)
        deadline = time.time() + 60
        last = None
        while time.time() < deadline:
            _, last = self.call('/p1/demo/tier-transition', token=token)
            if last['data']['phase'] in ('complete', 'failed'):
                break
            time.sleep(0.05)
        self.assertEqual(last['data']['phase'], 'complete', last['data'].get('error'))
        self.assertEqual(last['data']['final_tier'], 'QUARANTINE')
        self.assertNotIn(DEMO_IP, self.g.storage.devices())
        code, reset = self.call(
            '/p1/demo/tier-transition/reset', 'POST',
            {'observation_context': 'docker_simulation'}, token=token)
        self.assertEqual(code, 200)
        self.assertEqual(reset['data']['phase'], 'idle')

    def test_physical_context_forbidden(self):
        token = self.login('operator', OPERATOR_PASSWORD)
        with self.assertRaises(HTTPError) as denied:
            self.call(
                '/p1/demo/tier-transition', 'POST',
                {'scenario': 'prepare', 'observation_context': 'physical_observation'},
                token=token)
        self.assertEqual(denied.exception.code, 403)
        denied.exception.close()

    def test_viewer_forbidden(self):
        token = self.login('viewer', VIEWER_PASSWORD)
        with self.assertRaises(HTTPError) as forbidden:
            self.call(
                '/p1/demo/tier-transition', 'POST',
                {'scenario': 'prepare', 'observation_context': 'docker_simulation'},
                token=token)
        self.assertEqual(forbidden.exception.code, 403)
        forbidden.exception.close()


class TierTransitionDemoUiTests(unittest.TestCase):
    def test_ui_controls_present(self):
        from pathlib import Path
        html = (Path(__file__).resolve().parents[1] / 'trustedge' / 'static' / 'phase1.html').read_text()
        self.assertIn('tier-demo-card', html)
        self.assertIn("startTierDemo('soft_path')", html)
        self.assertIn("startTierDemo('hard_path')", html)
        self.assertIn("startTierDemo('full_soft_recovery')", html)
        self.assertIn('/demo/tier-transition', html)
        self.assertIn('_tierDemoStopPoll', html)
        self.assertIn('Enforcement state', html)


if __name__ == '__main__':
    unittest.main()
