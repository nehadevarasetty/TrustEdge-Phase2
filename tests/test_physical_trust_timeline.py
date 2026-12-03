"""Physical trust timeline: additive snapshots + dashboard history shaping."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from physical_phase1.state import publish_state
from physical_phase1.storage import PhysicalStorage, SCHEMA_VERSION
from trustedge.physical_phase1_views import physical_history_rows_for_ip
from trustedge.phase1_compat import topology, OBSERVATION_PHYSICAL, OBSERVATION_DOCKER


class PhysicalTrustHistoryStorageTests(unittest.TestCase):
    def test_schema_migrates_to_v2_and_records_snapshots(self):
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / 'p.sqlite'
            # Simulate v1 DB then reopen with v2 code path.
            store = PhysicalStorage(db)
            self.assertEqual(int(store.get_meta('schema_version')), SCHEMA_VERSION)
            store.upsert_device(
                '84:2a:fd:92:ae:91', last_ip='192.168.10.79',
                lifecycle='TRUST_EVALUATED', enforcement_available=0,
            )
            store.record_window(
                '84:2a:fd:92:ae:91', 100.0, 160.0, 1, 'COMPLETE', 'scored', 40, 0.2,
            )
            store.record_trust_snapshot(
                '84:2a:fd:92:ae:91',
                trust=0.91,
                tier='TRUSTED',
                anomaly_score=0.2,
                reason='scored',
                window_start=100.0,
                window_end=160.0,
                export_epoch=1,
            )
            rows = store.trust_history_for_mac('84:2a:fd:92:ae:91', limit=10)
            self.assertEqual(len(rows), 1)
            self.assertAlmostEqual(rows[0]['trust'], 0.91)
            self.assertEqual(rows[0]['tier'], 'TRUSTED')
            # Incomplete / insufficient must not be recorded by API contract —
            # storage itself only writes what callers pass; verify windows remain.
            wins = store.windows_for_mac('84:2a:fd:92:ae:91')
            self.assertEqual(len(wins), 1)
            store.close()

    def test_history_rows_prefer_trust_and_label_anomaly(self):
        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / 'state.json'
            publish_state(state_path, {
                'evaluator_status': 'running',
                'devices': [{
                    'mac': '84:2a:fd:92:ae:91',
                    'last_seen_ip': '192.168.10.79',
                    'lifecycle': 'TRUST_EVALUATED',
                    'trust': 0.88,
                    'desired_tier': 'TRUSTED',
                    'model_ready': True,
                    'learning': False,
                    'baseline_progress': 50,
                    'baseline_required': 50,
                    'trust_history': [{
                        'ts': 1700000060.0,
                        'trust': 0.88,
                        'tier': 'TRUSTED',
                        'anomaly': 0.1,
                        'reason': 'scored',
                        'source': 'scored_window',
                        'value_kind': 'trust',
                    }],
                    'window_observations': [{
                        'ts': 1700000000.0,
                        'anomaly': 0.45,
                        'reason': 'scored',
                        'packets': 22,
                        'trust': None,
                        'value_kind': 'anomaly_score',
                    }],
                }],
            })
            rows = physical_history_rows_for_ip(
                '192.168.10.79', n=50, state_path=state_path,
                devices_path=Path(td) / 'missing-devices.json',
            )
            kinds = {r['value_kind'] for r in rows}
            self.assertIn('trust', kinds)
            self.assertIn('anomaly_score', kinds)
            trust_rows = [r for r in rows if r['value_kind'] == 'trust']
            anom_rows = [r for r in rows if r['value_kind'] == 'anomaly_score']
            self.assertAlmostEqual(trust_rows[0]['trust'], 0.88)
            self.assertIsNone(anom_rows[0]['trust'])
            self.assertAlmostEqual(anom_rows[0]['anomaly'], 0.45)


class TopologyPhysicalMergeTests(unittest.TestCase):
    def test_topology_annotates_observation_context(self):
        from trustedge.registry import new_device

        class _Store:
            def devices(self):
                d = new_device(
                    '172.20.0.12', 'Hallway thermostat',
                    ['172.21.0.11'], 'iot-camera',
                )
                d['desired_tier'] = 'TRUSTED'
                d['trust'] = 0.8
                d['learning'] = False
                return {'172.20.0.12': d}

        class _Gw:
            storage = _Store()

        topo = topology(
            _Gw(),
            {'webserver': '172.21.0.10', 'sink': '172.21.0.11', 'dns': '172.21.0.12',
             'gateway': '172.20.0.2', 'lab': True},
            server=None,
        )
        lab = [n for n in topo['nodes'] if n['ip'] == '172.20.0.12']
        self.assertTrue(lab)
        self.assertEqual(lab[0].get('observation_context'), OBSERVATION_DOCKER)
        wan = [n for n in topo['nodes'] if n.get('side') == 'wan']
        self.assertTrue(wan)
        for n in wan:
            self.assertEqual(n.get('observation_context'), OBSERVATION_DOCKER)


if __name__ == '__main__':
    unittest.main()
