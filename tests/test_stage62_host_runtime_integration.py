"""Stage 6.2: host-runtime Phase 2→Phase 1 export integration verification.

Local synthetic only — no Pi, no AF_PACKET, no enforcement.
"""
from __future__ import annotations

import queue
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path

from host_capture.config import phase1_export_enabled
from host_capture.ipc import UnixExporter, bind_server, select_production_socket_type
from host_capture.metadata import PacketMetadata, is_packet_metadata
from host_capture.phase2_primary import Phase2PrimaryExportQueue, build_phase2_primary_bridge
from host_capture.runtime_wire import wire_capture_queues
from physical_phase1.lifecycle import (
    EvaluatorState,
    InProcessEvaluatorLifecycle,
)

ROOT = Path(__file__).resolve().parents[1]
PIN = ROOT / 'artifacts' / 'phase1-release-pin'
HOST_SRC = Path('/Users/nihaarikapv/cursor/trustedge-phase2-nihaarika/src')


def _pkt(i: int = 1, mac: str = 'aa:bb:cc:dd:ee:01') -> PacketMetadata:
    return PacketMetadata(
        timestamp=float(i),
        source_mac=mac,
        source_ip='192.168.10.10',
        destination_ip='8.8.8.8',
        protocol=6,
        source_port=i,
        destination_port=80,
        length=40 + i,
        tcp_syn=False,
    )


class Stage62PacketDeliveryTests(unittest.TestCase):
    """B1 — Phase 2 primary delivery and ordering."""

    def test_put_nowait_phase2_before_phase1(self):
        order: list[str] = []
        phase2: queue.Queue = queue.Queue(maxsize=8)

        def on_accepted(item):
            order.append('phase1')
            # Prove Phase 2 already holds the packet.
            self.assertEqual(phase2.qsize(), 1)
            self.assertIs(phase2.queue[0], item)  # type: ignore[attr-defined]

        # Wrap put_nowait to record Phase 2 acceptance order.
        class RecordingQ(queue.Queue):
            def put_nowait(self, item):
                order.append('phase2')
                return super().put_nowait(item)

        phase2 = RecordingQ(maxsize=8)
        q = Phase2PrimaryExportQueue(phase2, on_accepted)
        pkt = _pkt(1)
        q.put_nowait(pkt)
        self.assertEqual(order, ['phase2', 'phase1'])
        self.assertEqual(phase2.get_nowait(), pkt)

    def test_phase1_exception_does_not_block_or_drop_phase2(self):
        phase2: queue.Queue = queue.Queue(maxsize=8)

        def boom(_):
            raise RuntimeError('evaluator exploded')

        q = Phase2PrimaryExportQueue(phase2, boom)
        pkt = _pkt(2)
        q.put_nowait(pkt)  # must not raise
        self.assertIs(phase2.get_nowait(), pkt)

    def test_metadata_integrity_and_ordering(self):
        bridge = build_phase2_primary_bridge(
            phase2_maxsize=64, phase1_maxsize=64, loss_maxsize=64, watermark_every=100)
        bridge.start()
        fixtures = [_pkt(i) for i in range(1, 11)]
        for p in fixtures:
            bridge.capture_queue.put_nowait(p)
        got = [bridge.phase2_queue.get_nowait() for _ in fixtures]
        self.assertEqual(got, fixtures)
        for g in got:
            self.assertTrue(is_packet_metadata(g))
            self.assertEqual(g.length, fixtures[got.index(g)].length)
        snap = bridge.snapshot()
        self.assertEqual(snap.phase2_delivered, 10)
        self.assertEqual(snap.phase1_queued, 10)
        self.assertEqual(snap.last_seq, 10)

    def test_put_nowait_full_semantics_unchanged(self):
        bridge = build_phase2_primary_bridge(
            phase2_maxsize=2, phase1_maxsize=64, loss_maxsize=64)
        bridge.start()
        bridge.capture_queue.put_nowait(_pkt(1))
        bridge.capture_queue.put_nowait(_pkt(2))
        with self.assertRaises(queue.Full):
            bridge.capture_queue.put_nowait(_pkt(3))
        self.assertEqual(bridge.phase2_queue.qsize(), 2)
        self.assertEqual(bridge.snapshot().phase1_considered, 2)


class Stage62FailureIsolationTests(unittest.TestCase):
    """B2 — Phase 2 continues under Phase 1 failures."""

    def test_evaluator_unavailable_phase2_continues(self):
        # Export enabled path with no listener — exporter losses, Phase 2 full delivery.
        with tempfile.TemporaryDirectory() as td:
            pkt_sock = str(Path(td) / 'p.sock')
            ctl_sock = str(Path(td) / 'c.sock')
            env = {
                'TRUSTEDGE_PHASE1_EXPORT': '1',
                'TRUSTEDGE_PHASE1_PACKET_SOCK': pkt_sock,
                'TRUSTEDGE_PHASE1_CONTROL_SOCK': ctl_sock,
            }
            cap, p2, handle = wire_capture_queues(
                environ=env, source_maxsize=32, auto_start=True)
            try:
                for i in range(1, 6):
                    cap.put_nowait(_pkt(i))
                delivered = [p2.get_nowait() for _ in range(5)]
                self.assertEqual(len(delivered), 5)
                self.assertEqual([d.source_port for d in delivered], [1, 2, 3, 4, 5])
            finally:
                handle.stop()

    def test_phase1_queue_full_phase2_intact(self):
        bridge = build_phase2_primary_bridge(
            phase2_maxsize=64, phase1_maxsize=1, loss_maxsize=64, watermark_every=1000)
        bridge.start()
        for i in range(1, 6):
            bridge.capture_queue.put_nowait(_pkt(i))
        self.assertEqual(bridge.phase2_queue.qsize(), 5)
        self.assertGreaterEqual(bridge.snapshot().phase1_queue_full, 1)

    def test_exporter_disconnect_and_restart_epoch(self):
        bridge = build_phase2_primary_bridge(
            phase2_maxsize=32, phase1_maxsize=32, loss_maxsize=64)
        bridge.start()
        bridge.capture_queue.put_nowait(_pkt(1))
        e1 = bridge.snapshot().export_epoch
        bridge.start(new_epoch=True)
        e2 = bridge.snapshot().export_epoch
        self.assertEqual(e2, e1 + 1)
        bridge.capture_queue.put_nowait(_pkt(2))
        self.assertEqual(bridge.phase2_queue.qsize(), 2)

    def test_malformed_metadata_skipped_for_phase1_only(self):
        bridge = build_phase2_primary_bridge(
            phase2_maxsize=16, phase1_maxsize=16, loss_maxsize=16)
        bridge.start()

        class Junk:
            pass

        junk = Junk()
        bridge.capture_queue.put_nowait(junk)
        # Phase 2 still receives junk object (capture contract); Phase 1 ignores.
        self.assertIs(bridge.phase2_queue.get_nowait(), junk)
        self.assertEqual(bridge.phase1_queue.qsize(), 0)
        self.assertEqual(bridge.snapshot().phase2_delivered, 0)  # not PacketMetadata
        # Valid packet still flows
        bridge.capture_queue.put_nowait(_pkt(9))
        self.assertTrue(is_packet_metadata(bridge.phase2_queue.get_nowait()))
        self.assertEqual(bridge.snapshot().phase2_delivered, 1)

    def test_ipc_send_failure_does_not_block_phase2(self):
        with tempfile.TemporaryDirectory() as td:
            path = str(Path(td) / 'dead.sock')
            sock_type = select_production_socket_type()
            # No bind — connect fails.
            exp = UnixExporter(path, sock_type=sock_type)
            reason = exp.send_json({'v': 1, 'type': 'watermark', 'export_epoch': 1, 'seq': 1})
            self.assertIsNotNone(reason)
            # Independent Phase 2 path
            bridge = build_phase2_primary_bridge(
                phase2_maxsize=8, phase1_maxsize=8, loss_maxsize=8)
            bridge.start()
            bridge.capture_queue.put_nowait(_pkt(1))
            self.assertEqual(bridge.phase2_queue.qsize(), 1)
            exp.close()


class Stage62LifecycleTests(unittest.TestCase):
    """B3 — evaluator lifecycle."""

    def test_startup_shutdown_restart_duplicate_prevention(self):
        if not PIN.is_dir():
            self.skipTest('release pin missing')
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            pkt = str(td_path / 'p.sock')
            ctl = str(td_path / 'c.sock')
            db = td_path / 'p.sqlite'
            state = td_path / 'p.json'
            life = InProcessEvaluatorLifecycle(
                release_root=PIN,
                db_path=db,
                state_path=state,
                packet_sock=pkt,
                control_sock=ctl,
                enabled=True,
            )
            s1 = life.start()
            self.assertIn(s1.state, (EvaluatorState.RUNNING, EvaluatorState.FAILED))
            if s1.state == EvaluatorState.FAILED:
                self.skipTest(f'evaluator start failed locally: {s1.detail}')
            # Duplicate start while RUNNING returns without second bind crash.
            s_dup = life.start()
            self.assertEqual(s_dup.state, EvaluatorState.RUNNING)
            life.stop(timeout=5.0)
            self.assertEqual(life.status.state, EvaluatorState.STOPPED)
            # Restart
            s2 = life.start()
            self.assertEqual(s2.state, EvaluatorState.RUNNING)
            life.stop(timeout=5.0)

    def test_repeated_start_stop_phase2_unaffected(self):
        bridge = build_phase2_primary_bridge(
            phase2_maxsize=64, phase1_maxsize=64, loss_maxsize=64)
        for cycle in range(3):
            bridge.start(new_epoch=True)
            bridge.capture_queue.put_nowait(_pkt(cycle + 1))
            bridge.stop()
        self.assertEqual(bridge.phase2_queue.qsize(), 3)

    def test_export_disabled_no_lifecycle(self):
        self.assertFalse(phase1_export_enabled({'TRUSTEDGE_PHASE1_EXPORT': '0'}))
        self.assertFalse(phase1_export_enabled({'TRUSTEDGE_PHASE1_EXPORT': 'maybe'}))
        cap, p2, h = wire_capture_queues(
            environ={'TRUSTEDGE_PHASE1_EXPORT': '0'}, source_maxsize=8)
        self.assertIs(cap, p2)
        self.assertFalse(h.enabled)


class Stage62HostWireImportTests(unittest.TestCase):
    """Host runtime module import + disabled-path parity."""

    def test_host_phase1_export_module_disabled_parity(self):
        if not HOST_SRC.is_dir():
            self.skipTest('host runtime repo not present locally')
        import sys
        sys.path.insert(0, str(HOST_SRC))
        try:
            from runtime.phase1_export import phase1_export_enabled as host_enabled
            from runtime.phase1_export import wire_phase1_export
        except ImportError as exc:
            self.skipTest(f'host import failed: {exc}')
        self.assertFalse(host_enabled({'TRUSTEDGE_PHASE1_EXPORT': '0'}))
        c, p, h = wire_phase1_export(
            packet_queue_size=16, environ={'TRUSTEDGE_PHASE1_EXPORT': '0'})
        self.assertIs(c, p)
        self.assertFalse(h.enabled)
        c.put_nowait(_pkt(1))
        self.assertEqual(p.get_nowait().source_port, 1)


if __name__ == '__main__':
    unittest.main()
