"""Read-only host-runtime → /p1 physical overlay bridge."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from trustedge.phase1_compat import OBSERVATION_DOCKER, OBSERVATION_PHYSICAL, device_snapshot
from trustedge.physical_bridge import physical_overlay_views
from trustedge.policy import SimulationPolicy
from trustedge.registry import new_device
from trustedge.service import Gateway
from trustedge.storage import Storage


class PhysicalBridgeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.snap = root / 'phase2-dashboard-state.json'
        self.meta = root / 'devices.json'
        self.meta.write_text(json.dumps({
            'devices': {
                'windows-laptop-01': {
                    'name': 'Windows test laptop',
                    'mac': 'b0:95:75:88:dd:2d',
                    'ip': '192.168.10.120',
                    'role': 'test-client',
                }
            }
        }), encoding='utf-8')
        self.snap.write_text(json.dumps({
            'generated_at': '2026-11-13T16:17:50+00:00',
            'devices': [
                {
                    'device_id': 'b0:95:75:88:dd:2d',
                    'mac': 'b0:95:75:88:dd:2d',
                    'name': 'Windows test laptop',
                    'ip': None,
                    'observation': 'current',
                    'last_window_end': '2026-11-13T16:17:50+00:00',
                    'baseline_status': 'ready',
                    'tier': 'QUARANTINE',
                    'trust_score': 0.19,
                },
                {
                    'device_id': 'aa:bb:cc:dd:ee:ff',
                    'mac': 'aa:bb:cc:dd:ee:ff',
                    'observation': 'current',
                    'last_window_end': '2026-11-13T16:17:50+00:00',
                },
                {
                    'device_id': 'b0:95:75:88:dd:2d',
                    'mac': 'b0:95:75:88:dd:2d',
                    'observation': 'historical',
                    'last_window_end': '2026-10-01T00:00:00+00:00',
                },
            ],
        }), encoding='utf-8')

    def tearDown(self):
        self.tmp.cleanup()

    def test_overlay_requires_registry_and_current_observation(self):
        views = physical_overlay_views(self.snap, self.meta)
        self.assertEqual(len(views), 1)
        v = views[0]
        self.assertEqual(v['ip'], '192.168.10.120')
        self.assertEqual(v['mac'], 'b0:95:75:88:dd:2d')
        self.assertEqual(v['name'], 'Windows test laptop')
        self.assertEqual(v['observation_context'], OBSERVATION_PHYSICAL)
        self.assertFalse(v['simulated'])
        self.assertTrue(v['host_runtime_observation'])
        self.assertFalse(v['trust_available'])
        self.assertIsNone(v['trust_score'])
        self.assertIsNone(v['tier'])
        self.assertEqual(v['pipeline_trust'], 'unavailable')
        self.assertEqual(v['last_seen'], '2026-11-13T16:17:50+00:00')
        # Host candidate trust must not be copied into Phase 1 fields.
        self.assertNotEqual(v['tier'], 'QUARANTINE')

    def test_device_snapshot_merges_overlay_without_storage_write(self):
        store = Storage(':memory:', 'simulation')
        g = Gateway(store, SimulationPolicy())
        g.reconcile()
        g.register('172.20.0.10', 'Studio laptop', ['172.21.0.10'], 'laptop')
        import os
        os.environ['TRUSTEDGE_PHYSICAL_SNAPSHOT_PATH'] = str(self.snap)
        os.environ['TRUSTEDGE_PHYSICAL_DEVICES_PATH'] = str(self.meta)
        try:
            snap = device_snapshot(g)
        finally:
            os.environ.pop('TRUSTEDGE_PHYSICAL_SNAPSHOT_PATH', None)
            os.environ.pop('TRUSTEDGE_PHYSICAL_DEVICES_PATH', None)
        ips = [d['ip'] for d in snap]
        self.assertIn('172.20.0.10', ips)
        self.assertIn('192.168.10.120', ips)
        phys = next(d for d in snap if d['ip'] == '192.168.10.120')
        self.assertEqual(phys['observation_context'], OBSERVATION_PHYSICAL)
        docker = next(d for d in snap if d['ip'] == '172.20.0.10')
        self.assertEqual(docker['observation_context'], OBSERVATION_DOCKER)
        # Overlay must not enroll into Gateway storage / nft path.
        self.assertNotIn('192.168.10.120', store.devices())

    def test_missing_snapshot_returns_empty(self):
        views = physical_overlay_views(
            Path(self.tmp.name) / 'missing.json', self.meta)
        self.assertEqual(views, [])


if __name__ == '__main__':
    unittest.main()
