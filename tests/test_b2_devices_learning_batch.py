"""B2: Physical devices isolation + learning_status batching (no live Pi)."""
from __future__ import annotations

import unittest
from unittest.mock import MagicMock, patch

from trustedge.phase1_compat import (
    OBSERVATION_DOCKER,
    OBSERVATION_PHYSICAL,
    device_snapshot,
    learning_status,
)


class FakeStorage:
    def __init__(self, devices, windows_by_ip=None):
        self._devices = devices
        self._windows_by_ip = windows_by_ip or {}
        self.windows_calls = []

    def devices(self):
        return self._devices

    def windows(self, ip=None, limit=None):
        self.windows_calls.append((ip, limit))
        if ip is None:
            # bulk newest-first across devices
            rows = []
            for dip, wins in self._windows_by_ip.items():
                for w in wins:
                    rows.append({**w, 'ip': dip})
            return rows[: (limit or 500)]
        return list(self._windows_by_ip.get(ip, []))[: (limit or 80)]

    def get_meta(self, key, default=None):
        return default

    def has_model(self, ip):
        return True

    def transaction(self):
        from contextlib import nullcontext
        return nullcontext()

    def set_meta(self, key, value):
        return None


class DeviceSnapshotPhysicalIsolationTests(unittest.TestCase):
    def test_physical_context_skips_docker_batch(self):
        store = FakeStorage({
            '172.20.0.10': {
                'ip': '172.20.0.10', 'name': 'laptop', 'deleting': False,
                'device_type': 'custom', 'trust': 0.9, 'desired_tier': 'TRUSTED',
                'learning': False, 'baseline': [], 'detection_windows': 1,
            },
        }, {'172.20.0.10': [{'packets': 1, 'timestamp': 't', 'score': 0.1}]})
        gw = MagicMock()
        gw.storage = store
        server = MagicMock()
        server.window_seconds = 60
        server.gateway = gw

        with patch(
            'trustedge.physical_phase1_views.physical_devices_for_dashboard',
            return_value=[{
                'ip': '192.168.10.79',
                'name': 'Win',
                'observation_context': OBSERVATION_PHYSICAL,
                'tier': 'TRUSTED',
                'trust_score': 0.9,
            }],
        ):
            views = device_snapshot(
                gw, server, observation_context=OBSERVATION_PHYSICAL)

        self.assertEqual(len(store.windows_calls), 0)
        self.assertEqual(len(views), 1)
        self.assertEqual(views[0]['ip'], '192.168.10.79')

    def test_unscoped_still_batches_docker(self):
        store = FakeStorage({
            '172.20.0.10': {
                'ip': '172.20.0.10', 'name': 'laptop', 'deleting': False,
                'device_type': 'custom', 'trust': 0.9, 'desired_tier': 'TRUSTED',
                'learning': False, 'baseline': list(range(50)),
                'detection_windows': 50, 'signature_state': {},
                'destinations': [],
            },
        }, {'172.20.0.10': [
            {'packets': 1, 'timestamp': 't', 'score': 0.1, 'ip': '172.20.0.10'},
        ]})
        gw = MagicMock()
        gw.storage = store
        server = MagicMock()
        server.window_seconds = 60
        server.gateway = gw

        with patch(
            'trustedge.physical_phase1_views.physical_devices_for_dashboard',
            return_value=[],
        ):
            views = device_snapshot(gw, server, observation_context=None)

        # One bulk windows(limit=...) call, not per-IP.
        self.assertTrue(any(ip is None for ip, _ in store.windows_calls))
        self.assertTrue(any(v.get('ip') == '172.20.0.10' for v in views))


class LearningStatusBatchTests(unittest.TestCase):
    def test_learning_status_uses_single_bulk_windows_query(self):
        devices = {}
        windows_by_ip = {}
        for i, ip in enumerate(
                ('172.20.0.10', '172.20.0.11', '172.20.0.12')):
            devices[ip] = {
                'ip': ip, 'name': f'd{i}', 'deleting': False,
                'device_type': 'custom', 'trust': 0.9, 'desired_tier': 'TRUSTED',
                'learning': False, 'baseline': list(range(50)),
                'detection_windows': 50, 'signature_state': {},
                'destinations': [],
            }
            windows_by_ip[ip] = [
                {'packets': 1, 'timestamp': 't', 'score': 0.1, 'ip': ip},
            ]
        store = FakeStorage(devices, windows_by_ip)
        gw = MagicMock()
        gw.storage = store
        server = MagicMock()
        server.window_seconds = 60
        server.gateway = gw

        with patch(
            'trustedge.physical_phase1_views.physical_devices_for_dashboard',
            return_value=[],
        ):
            learning_status(gw, server)

        per_ip = [c for c in store.windows_calls if c[0] is not None]
        bulk = [c for c in store.windows_calls if c[0] is None]
        self.assertGreaterEqual(len(bulk), 1)
        # Must not fan out 2 queries per device (legacy N+1).
        self.assertLess(len(per_ip), 3)


if __name__ == '__main__':
    unittest.main()
