"""Stage 5.3: Phase 2 put_nowait-first delivery + evaluator lifecycle."""
from __future__ import annotations

import queue
import struct
import tempfile
import threading
import time
import unittest
from pathlib import Path

from host_capture.config import phase1_export_enabled
from host_capture.ipc import decode_stream_messages, select_production_socket_type
from host_capture.metadata import PacketMetadata
from host_capture.phase2_primary import build_phase2_primary_bridge
from host_capture.runtime_wire import wire_capture_queues
from physical_phase1.lifecycle import (
    EvaluatorState,
    InProcessEvaluatorLifecycle,
)

ROOT = Path(__file__).resolve().parents[1]
PIN = ROOT / 'artifacts' / 'phase1-release-pin'


def _pkt(i=1, mac='aa:bb:cc:dd:ee:01'):
    return PacketMetadata(
        timestamp=float(i), source_mac=mac,
        source_ip='192.168.10.10', destination_ip='8.8.8.8',
        protocol=6, source_port=1, destination_port=80,
        length=40, tcp_syn=False,
    )


class PutNowaitPrimaryTests(unittest.TestCase):
    def test_phase2_full_does_not_send_to_phase1(self):
        bridge = build_phase2_primary_bridge(
            phase2_maxsize=2, phase1_maxsize=64, loss_maxsize=64)
        bridge.start()
        q = bridge.capture_queue
        q.put_nowait(_pkt(1))
        q.put_nowait(_pkt(2))
        with self.assertRaises(queue.Full):
            q.put_nowait(_pkt(3))
        # Phase 1 should only have considered the two accepted packets
        snap = bridge.snapshot()
        self.assertEqual(snap.phase2_delivered, 2)
        self.assertEqual(snap.phase1_considered, 2)
        self.assertEqual(bridge.phase2_queue.qsize(), 2)

    def test_phase1_full_does_not_drop_phase2(self):
        bridge = build_phase2_primary_bridge(
            phase2_maxsize=64, phase1_maxsize=1, loss_maxsize=64,
            watermark_every=1000)
        bridge.start()
        # Fill phase1 after first accept (leave one slot used)
        bridge.capture_queue.put_nowait(_pkt(1))
        # Second accept → phase1 Full → loss, Phase 2 still has both
        bridge.capture_queue.put_nowait(_pkt(2))
        bridge.capture_queue.put_nowait(_pkt(3))
        self.assertEqual(bridge.phase2_queue.qsize(), 3)
        snap = bridge.snapshot()
        self.assertEqual(snap.phase2_delivered, 3)
        self.assertGreaterEqual(snap.phase1_queue_full, 1)

    def test_wire_enabled_put_nowait_parity_with_disabled(self):
        fixtures = [_pkt(i, mac=f'aa:bb:cc:dd:ee:{i:02x}') for i in range(1, 8)]
        # Disabled
        c0, p0, h0 = wire_capture_queues(environ={'TRUSTEDGE_PHASE1_EXPORT': '0'},
                                         source_maxsize=32)
        accepted0 = []
        for pkt in fixtures:
            try:
                c0.put_nowait(pkt)
                accepted0.append(pkt)
            except queue.Full:
                break
        got0 = [p0.get_nowait() for _ in accepted0]
        h0.stop()

        with tempfile.TemporaryDirectory() as td:
            env = {
                'TRUSTEDGE_PHASE1_EXPORT': '1',
                'TRUSTEDGE_PHASE1_QUEUE_MAXSIZE': '128',
            }
            c1, p1, h1 = wire_capture_queues(
                environ=env, source_maxsize=32,
                packet_sock=str(Path(td) / 'p.sock'),
                control_sock=str(Path(td) / 'c.sock'),
            )
            h1.start()
            accepted1 = []
            for pkt in fixtures:
                try:
                    c1.put_nowait(pkt)
                    accepted1.append(pkt)
                except queue.Full:
                    break
            got1 = [p1.get_nowait() for _ in accepted1]
            h1.stop()

        self.assertEqual([p.source_mac for p in got0], [p.source_mac for p in got1])
        self.assertEqual(len(got0), len(fixtures))
        self.assertEqual(len(got1), len(fixtures))

    def test_same_object_identity_after_put_nowait(self):
        with tempfile.TemporaryDirectory() as td:
            c, p2, h = wire_capture_queues(
                environ={'TRUSTEDGE_PHASE1_EXPORT': '1'},
                source_maxsize=16,
                packet_sock=str(Path(td) / 'p.sock'),
                control_sock=str(Path(td) / 'c.sock'),
            )
            h.start()
            pkt = _pkt(9)
            c.put_nowait(pkt)
            self.assertIs(p2.get_nowait(), pkt)
            h.stop()


class KillSwitchTests(unittest.TestCase):
    def test_invalid_fail_closed(self):
        self.assertFalse(phase1_export_enabled({'TRUSTEDGE_PHASE1_EXPORT': 'banana'}))


class IpcFrameAdversarialTests(unittest.TestCase):
    def test_partial_and_multi_frame_decode(self):
        import json
        msg1 = json.dumps({'v': 1, 'type': 'packet', 'seq': 1}, separators=(',', ':'), sort_keys=True).encode()
        msg2 = json.dumps({'v': 1, 'type': 'watermark', 'seq': 1}, separators=(',', ':'), sort_keys=True).encode()
        framed = struct.pack('!I', len(msg1)) + msg1 + struct.pack('!I', len(msg2)) + msg2
        buf = bytearray()
        # Feed byte-by-byte
        out = []
        for b in framed:
            buf.append(b)
            out.extend(decode_stream_messages(buf))
        self.assertEqual(len(out), 2)
        self.assertEqual(out[0]['seq'], 1)
        self.assertEqual(out[1]['type'], 'watermark')

    def test_oversized_frame_rejected(self):
        buf = bytearray(struct.pack('!I', 10**7))  # too large
        with self.assertRaises(ValueError):
            decode_stream_messages(buf)

    def test_production_transport_not_dgram(self):
        import socket
        self.assertNotEqual(select_production_socket_type(), socket.SOCK_DGRAM)


class EvaluatorLifecycleTests(unittest.TestCase):
    def test_disabled_does_not_start(self):
        with tempfile.TemporaryDirectory() as td:
            life = InProcessEvaluatorLifecycle(
                release_root=PIN,
                db_path=Path(td) / 'p.sqlite',
                state_path=Path(td) / 's.json',
                packet_sock=str(Path(td) / 'p.sock'),
                control_sock=str(Path(td) / 'c.sock'),
                enabled=False,
            )
            st = life.start()
            self.assertEqual(st.state, EvaluatorState.DISABLED)
            life.stop()

    def test_start_stop_running(self):
        with tempfile.TemporaryDirectory() as td:
            life = InProcessEvaluatorLifecycle(
                release_root=PIN,
                db_path=Path(td) / 'p.sqlite',
                state_path=Path(td) / 's.json',
                packet_sock=str(Path(td) / 'p.sock'),
                control_sock=str(Path(td) / 'c.sock'),
                enabled=True,
            )
            st = life.start()
            self.assertEqual(st.state, EvaluatorState.RUNNING)
            # Duplicate start is no-op / stays running
            st2 = life.start()
            self.assertEqual(st2.state, EvaluatorState.RUNNING)
            stopped = life.stop(timeout=3.0)
            self.assertEqual(stopped.state, EvaluatorState.STOPPED)
            # Second stop safe
            self.assertEqual(life.stop().state, EvaluatorState.STOPPED)

    def test_enforcement_flag_always_false(self):
        st = InProcessEvaluatorLifecycle(
            release_root=PIN, db_path='/tmp/x', state_path='/tmp/y',
            packet_sock='/tmp/a', control_sock='/tmp/b', enabled=False,
        ).status.as_dict()
        self.assertFalse(st['enforcement_available'])


class EndToEndSynthetic53(unittest.TestCase):
    """Synthetic fixture path: put_nowait → bridge → in-process evaluator."""

    def test_packet_reaches_evaluator_state(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            pkt_sock = str(base / 'p.sock')
            ctl_sock = str(base / 'c.sock')
            life = InProcessEvaluatorLifecycle(
                release_root=PIN,
                db_path=base / 'db.sqlite',
                state_path=base / 'state.json',
                packet_sock=pkt_sock,
                control_sock=ctl_sock,
                enabled=True,
            )
            self.assertEqual(life.start().state, EvaluatorState.RUNNING)
            env = {
                'TRUSTEDGE_PHASE1_EXPORT': '1',
                'TRUSTEDGE_PHASE1_PACKET_SOCK': pkt_sock,
                'TRUSTEDGE_PHASE1_CONTROL_SOCK': ctl_sock,
            }
            cap, p2, handle = wire_capture_queues(
                environ=env, source_maxsize=64,
                packet_sock=pkt_sock, control_sock=ctl_sock,
            )
            handle.start()
            for i in range(5):
                cap.put_nowait(_pkt(i + 1))
            # Phase 2 got them
            self.assertEqual(p2.qsize(), 5)
            time.sleep(0.8)
            handle.stop()
            life.stop()
            # State published
            self.assertTrue((base / 'state.json').is_file())


if __name__ == '__main__':
    unittest.main()
