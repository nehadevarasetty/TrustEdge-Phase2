"""Stage 5 final end-to-end synthetic path (labelled TEST DATA)."""
from __future__ import annotations

import json
import tempfile
import time
import unittest
from pathlib import Path

from host_capture.metadata import PacketMetadata
from host_capture.runtime_wire import wire_capture_queues
from physical_phase1.lifecycle import EvaluatorState, InProcessEvaluatorLifecycle
from physical_phase1.state import load_state
from trustedge.physical_phase1_views import physical_phase1_views

ROOT = Path(__file__).resolve().parents[1]
PIN = ROOT / 'artifacts' / 'phase1-release-pin'


def _pkt(mac, ts, ip='192.168.10.70', proto=6, syn=False):
    return PacketMetadata(
        timestamp=ts, source_mac=mac, source_ip=ip, destination_ip='8.8.8.8',
        protocol=proto, source_port=40000, destination_port=443 if proto != 1 else None,
        length=60, tcp_syn=syn, dns_label=None, dns_response=False, dns_nxdomain=False,
    )


class Stage5FinalE2E(unittest.TestCase):
    def test_full_path_put_nowait_to_dashboard(self):
        """SYNTHETIC FIXTURES ONLY — not live physical observations."""
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            pkt_sock = str(base / 'run' / 'p.sock')
            ctl_sock = str(base / 'run' / 'c.sock')
            Path(pkt_sock).parent.mkdir(parents=True)
            devices = base / 'devices.json'
            devices.write_text(json.dumps({
                'devices': [
                    {'mac': 'aa:bb:cc:dd:01:01', 'ip': '192.168.10.70', 'name': 'cam-syn'},
                    {'mac': 'aa:bb:cc:dd:02:02', 'ip': '192.168.10.71', 'name': 'bulb-syn'},
                ]
            }), encoding='utf-8')
            state = base / 'physical-phase1-state.json'
            db = base / 'physical.sqlite'

            life = InProcessEvaluatorLifecycle(
                release_root=PIN, db_path=db, state_path=state,
                packet_sock=pkt_sock, control_sock=ctl_sock, enabled=True,
            )
            self.assertEqual(life.start().state, EvaluatorState.RUNNING)

            env = {
                'TRUSTEDGE_PHASE1_EXPORT': '1',
                'TRUSTEDGE_PHASE1_PACKET_SOCK': pkt_sock,
                'TRUSTEDGE_PHASE1_CONTROL_SOCK': ctl_sock,
            }
            cap, p2, handle = wire_capture_queues(
                environ=env, source_maxsize=256,
                packet_sock=pkt_sock, control_sock=ctl_sock, watermark_every=5,
            )
            handle.start()

            macs = ['aa:bb:cc:dd:01:01', 'aa:bb:cc:dd:02:02']
            ips = ['192.168.10.70', '192.168.10.71']
            # Complete window material (≥5 pkts) per MAC
            for mac, ip in zip(macs, ips):
                for i in range(6):
                    cap.put_nowait(_pkt(mac, 10.0 + i * 0.1, ip=ip))
            self.assertEqual(p2.qsize(), 12)

            time.sleep(1.0)
            handle.stop()
            # Force watermark/tick completeness path via evaluator already running
            life.stop()

            # Re-open evaluator briefly to publish after packets (in-process already ticked)
            # State file should exist from lifecycle
            doc = load_state(state)
            self.assertIsNotNone(doc)
            self.assertEqual(doc.get('schema'), 'physical-phase1-state-v1')
            self.assertFalse(doc.get('enforcement_available', True))

            bundle = physical_phase1_views(str(state), str(devices))
            self.assertIsNotNone(bundle)
            self.assertFalse(bundle['enforcement_available'])
            for d in bundle['devices']:
                self.assertEqual(d['flag_fidelity'], 'syn_only')
                self.assertFalse(d['enforcement_available'])

    def test_export_off_no_evaluator_side_effects(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            life = InProcessEvaluatorLifecycle(
                release_root=PIN,
                db_path=base / 'db.sqlite',
                state_path=base / 'state.json',
                packet_sock=str(base / 'p.sock'),
                control_sock=str(base / 'c.sock'),
                enabled=False,
            )
            self.assertEqual(life.start().state, EvaluatorState.DISABLED)
            cap, p2, h = wire_capture_queues(environ={'TRUSTEDGE_PHASE1_EXPORT': '0'})
            self.assertIs(cap, p2)
            cap.put_nowait(_pkt('aa:bb:cc:dd:ee:99', 1.0))
            self.assertEqual(p2.qsize(), 1)
            self.assertFalse((base / 'state.json').exists())
            h.stop()
            life.stop()


if __name__ == '__main__':
    unittest.main()
