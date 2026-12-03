"""Gateway infrastructure role — exempt from endpoint learning."""
from __future__ import annotations

import json
import tempfile
import time
import unittest
from pathlib import Path

from physical_phase1.evaluator import PhysicalEvaluator
from physical_phase1.infrastructure import infrastructure_macs, load_registry

ROOT = Path(__file__).resolve().parents[1]
PIN = ROOT / 'artifacts' / 'phase1-release-pin'
GW = 'e8:03:12:06:19:dd'
EP = '84:2a:fd:92:ae:91'


def _pkt(seq, ts, epoch=1, mac=EP, syn=False, sport=None):
    return {
        'v': 1, 'type': 'packet', 'export_epoch': epoch, 'seq': seq,
        'ts': ts, 'source_mac': mac,
        'source_ip': '192.168.10.79' if mac == EP else '192.168.10.1',
        'destination_ip': '8.8.8.8',
        'protocol': 6, 'source_port': sport or (40000 + seq), 'destination_port': 443,
        'length': 60, 'tcp_syn': syn,
    }


class InfrastructureTests(unittest.TestCase):
    def test_registry_marks_gateway(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'devices.json'
            path.write_text(json.dumps({
                'devices': {
                    'iot-gateway': {
                        'name': 'Gateway', 'mac': GW, 'ip': '192.168.10.1',
                        'role': 'raspberry-pi-gateway', 'device_type': 'iot-gateway',
                    },
                    'laptop': {
                        'name': 'Windows', 'mac': EP, 'ip': '192.168.10.79',
                        'role': 'windows-endpoint',
                    },
                }
            }), encoding='utf-8')
            reg = load_registry(path)
            self.assertIn(GW, infrastructure_macs(reg))
            self.assertNotIn(EP, infrastructure_macs(reg))

    def test_gateway_packets_do_not_open_windows(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            devices = td / 'devices.json'
            devices.write_text(json.dumps({
                'devices': {
                    'iot-gateway': {
                        'name': 'Gateway', 'mac': GW, 'ip': '192.168.10.1',
                        'role': 'raspberry-pi-gateway', 'device_type': 'iot-gateway',
                    },
                }
            }), encoding='utf-8')
            # Seed a prior LEARNING row with 14 baseline count to prove preservation.
            from physical_phase1.storage import PhysicalStorage
            db = td / 'p.sqlite'
            st = PhysicalStorage(db)
            st.upsert_device(
                GW, lifecycle='LEARNING', learning=1, baseline_count=14,
                trust=0.75, desired_tier='CAUTIOUS', last_window_reason='PORT_SCAN')
            st.close()

            ev = PhysicalEvaluator(
                PIN, db, td / 'state.json', devices_path=devices)
            ev.bootstrap()
            row = ev.storage.get_device(GW)
            self.assertEqual(row['lifecycle'], 'INFRASTRUCTURE')
            self.assertEqual(row['baseline_count'], 14)
            self.assertEqual(row['learning'], 0)
            self.assertIsNone(row['trust'])
            self.assertIsNone(row['desired_tier'])

            t0 = time.time()
            # Gateway packets must be seq-accounted but never create DeviceWindows.
            for i in range(1, 8):
                ev.handle_packet(_pkt(i, t0 + i * 0.01, mac=GW))
            self.assertNotIn(GW, ev.devices)
            self.assertEqual(ev.health.expected_next_seq, 8)
            row2 = ev.storage.get_device(GW)
            self.assertEqual(row2['lifecycle'], 'INFRASTRUCTURE')
            self.assertEqual(row2['baseline_count'], 14)
            self.assertEqual(row2['last_window_reason'], 'infrastructure_exempt')
            ev.stop()


if __name__ == '__main__':
    unittest.main()
