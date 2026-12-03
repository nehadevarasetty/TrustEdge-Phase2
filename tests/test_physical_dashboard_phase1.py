"""D5: physical dashboard views — no enforcement, prefer Phase 1 state JSON."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from trustedge.physical_phase1_views import (
    physical_phase1_views,
    physical_devices_for_dashboard,
)


class DashboardPhysicalTests(unittest.TestCase):
    def test_reads_state_json_enforcement_false(self):
        with tempfile.TemporaryDirectory() as td:
            state = Path(td) / 'state.json'
            devices = Path(td) / 'devices.json'
            devices.write_text(json.dumps({
                'devices': [{
                    'mac': 'aa:bb:cc:dd:ee:01',
                    'ip': '192.168.10.10',
                    'name': 'iot-cam',
                }]
            }), encoding='utf-8')
            state.write_text(json.dumps({
                'schema': 'physical-phase1-state-v1',
                'evaluator_status': 'running',
                'enforcement_available': False,
                'flag_fidelity': 'syn_only',
                'packet_size_semantics': 'ipv4_total_length',
                'devices': [{
                    'mac': 'aa:bb:cc:dd:ee:01',
                    'last_seen_ip': '192.168.10.10',
                    'lifecycle': 'LEARNING',
                    'baseline_progress': 3,
                    'baseline_required': 50,
                    'model_ready': False,
                    'learning': True,
                    'incomplete_window_count': 1,
                    'last_window_reason': 'insufficient_packets',
                    'stale': False,
                    'degraded': False,
                    'flag_fidelity': 'syn_only',
                    'packet_size_semantics': 'ipv4_total_length',
                    'enforcement_available': False,
                }],
            }), encoding='utf-8')
            bundle = physical_phase1_views(str(state), str(devices))
            self.assertIsNotNone(bundle)
            self.assertFalse(bundle['enforcement_available'])
            self.assertEqual(len(bundle['devices']), 1)
            d = bundle['devices'][0]
            self.assertFalse(d['enforcement_available'])
            self.assertEqual(d['flag_fidelity'], 'syn_only')
            self.assertEqual(d['packet_size_semantics'], 'ipv4_total_length')
            self.assertEqual(d['incomplete_window_count'], 1)
            self.assertIsNone(d['trust_score'])  # not TRUST_EVALUATED
            self.assertIn('enforcement', d['unavailable'])

    def test_unavailable_state_when_missing(self):
        with tempfile.TemporaryDirectory() as td:
            bundle = physical_phase1_views(
                str(Path(td) / 'missing.json'),
                str(Path(td) / 'devices.json'),
            )
            self.assertIsNone(bundle)

    def test_no_fabricated_trust_from_learning(self):
        with tempfile.TemporaryDirectory() as td:
            state = Path(td) / 'state.json'
            devices = Path(td) / 'devices.json'
            devices.write_text(json.dumps({
                'devices': [{'mac': 'aa:bb:cc:dd:ee:02', 'ip': '192.168.10.11', 'name': 'x'}]
            }), encoding='utf-8')
            state.write_text(json.dumps({
                'schema': 'physical-phase1-state-v1',
                'evaluator_status': 'running',
                'devices': [{
                    'mac': 'aa:bb:cc:dd:ee:02',
                    'last_seen_ip': '192.168.10.11',
                    'lifecycle': 'LEARNING',
                    'trust': 0.99,  # must not surface until TRUST_EVALUATED
                    'desired_tier': 'TRUSTED',
                    'baseline_progress': 1,
                    'baseline_required': 50,
                    'learning': True,
                    'model_ready': False,
                    'enforcement_available': False,
                }],
            }), encoding='utf-8')
            d = physical_phase1_views(str(state), str(devices))['devices'][0]
            self.assertIsNone(d['trust_score'])
            self.assertIsNone(d['tier'])
            self.assertFalse(d['trust_available'])

    def test_registry_classification_not_name_substring(self):
        """Prior eth1 host name containing 'laptop' must not become type=laptop."""
        with tempfile.TemporaryDirectory() as td:
            state = Path(td) / 'state.json'
            devices = Path(td) / 'devices.json'
            devices.write_text(json.dumps({
                'devices': {
                    'wifi-router': {
                        'name': 'Wi-Fi Router',
                        'mac': 'b0:95:75:88:dd:2d',
                        'ip': '192.168.10.120',
                        'role': 'wifi-router',
                        'classification': 'Wi-Fi Router',
                    },
                    'gateway': {
                        'name': 'Gateway',
                        'mac': 'e8:03:12:06:19:dd',
                        'ip': '192.168.10.1',
                        'role': 'raspberry-pi-gateway',
                        'classification': 'Raspberry Pi IoT Gateway',
                    },
                    'laptop': {
                        'name': 'Windows Test Laptop',
                        'mac': '84:2a:fd:92:ae:91',
                        'ip': '192.168.10.79',
                        'role': 'windows-endpoint',
                        'classification': 'Windows Endpoint',
                    },
                }
            }), encoding='utf-8')
            rows = []
            for mac, ip, tier, trust in (
                ('b0:95:75:88:dd:2d', '192.168.10.120', 'CAUTIOUS', 0.5),
                ('e8:03:12:06:19:dd', '192.168.10.1', 'TRUSTED', 0.99),
                ('84:2a:fd:92:ae:91', '192.168.10.79', 'QUARANTINE', 0.95),
            ):
                rows.append({
                    'mac': mac,
                    'last_seen_ip': ip,
                    'lifecycle': 'TRUST_EVALUATED',
                    'trust': trust,
                    'desired_tier': tier,
                    'baseline_progress': 50,
                    'baseline_required': 50,
                    'learning': False,
                    'model_ready': True,
                    'enforcement_available': False,
                })
            state.write_text(json.dumps({
                'schema': 'physical-phase1-state-v1',
                'evaluator_status': 'running',
                'devices': rows,
            }), encoding='utf-8')
            views = {d['ip']: d for d in physical_phase1_views(str(state), str(devices))['devices']}
            self.assertEqual(views['192.168.10.120']['name'], 'Wi-Fi Router')
            self.assertEqual(views['192.168.10.120']['classification'], 'Wi-Fi Router')
            self.assertEqual(views['192.168.10.120']['type'], 'wifi-router')
            self.assertEqual(views['192.168.10.1']['name'], 'Gateway')
            self.assertEqual(views['192.168.10.1']['classification'], 'Raspberry Pi IoT Gateway')
            self.assertEqual(views['192.168.10.1']['type'], 'iot-gateway')
            self.assertEqual(views['192.168.10.79']['name'], 'Windows Test Laptop')
            self.assertEqual(views['192.168.10.79']['classification'], 'Windows Endpoint')
            self.assertEqual(views['192.168.10.79']['type'], 'laptop')


if __name__ == '__main__':
    unittest.main()
