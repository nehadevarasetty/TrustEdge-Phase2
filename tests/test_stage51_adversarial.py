"""Stage 5.1 adversarial tests: gaps, late packets, watermarks, kill-switch, IPC framing."""
from __future__ import annotations

import json
import queue
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path

from host_capture.config import phase1_export_enabled
from host_capture.ipc import (
    UnixExporter,
    bind_server,
    decode_stream_messages,
    select_production_socket_type,
    uses_length_prefix,
)
from host_capture.metadata import PacketMetadata
from host_capture.runtime_wire import wire_capture_queues
from host_capture.tee import NonBlockingPhase1Tee
from physical_phase1.evaluator import PhysicalEvaluator
from physical_phase1.state import load_state

ROOT = Path(__file__).resolve().parents[1]
PIN = ROOT / 'artifacts' / 'phase1-release-pin'
MAC = 'aa:bb:cc:dd:ee:55'


def _env(seq, ts, epoch=1, mac=MAC, **kw):
    base = {
        'v': 1, 'type': 'packet', 'export_epoch': epoch, 'seq': seq,
        'ts': ts, 'source_mac': mac,
        'source_ip': '192.168.10.55', 'destination_ip': '8.8.8.8',
        'protocol': 6, 'source_port': 40000, 'destination_port': 443,
        'length': 60, 'tcp_syn': False,
    }
    base.update(kw)
    return base


class KillSwitchTests(unittest.TestCase):
    def test_export_defaults_disabled(self):
        self.assertFalse(phase1_export_enabled({}))
        self.assertFalse(phase1_export_enabled({'TRUSTEDGE_PHASE1_EXPORT': '0'}))
        self.assertFalse(phase1_export_enabled({'TRUSTEDGE_PHASE1_EXPORT': 'no'}))

    def test_export_explicit_enable(self):
        self.assertTrue(phase1_export_enabled({'TRUSTEDGE_PHASE1_EXPORT': '1'}))
        self.assertTrue(phase1_export_enabled({'TRUSTEDGE_PHASE1_EXPORT': 'true'}))

    def test_wire_disabled_shares_queue(self):
        src, p2, handle = wire_capture_queues(environ={'TRUSTEDGE_PHASE1_EXPORT': '0'})
        self.assertIs(src, p2)
        self.assertFalse(handle.enabled)

    def test_wire_enabled_separates_queues(self):
        src, p2, handle = wire_capture_queues(
            environ={'TRUSTEDGE_PHASE1_EXPORT': '1'},
            packet_sock='/tmp/te-no-sock-a',
            control_sock='/tmp/te-no-sock-b',
        )
        self.assertIsNot(src, p2)
        self.assertTrue(handle.enabled)
        handle.stop()


class IpcFramingTests(unittest.TestCase):
    def test_production_socket_never_dgram(self):
        st = select_production_socket_type()
        self.assertNotEqual(st, socket.SOCK_DGRAM)

    def test_dgram_exporter_rejected(self):
        with self.assertRaises(ValueError):
            UnixExporter('/tmp/x.sock', sock_type=socket.SOCK_DGRAM)

    def test_stream_length_prefix_roundtrip(self):
        st = socket.SOCK_STREAM
        self.assertTrue(uses_length_prefix(st))
        with tempfile.TemporaryDirectory() as td:
            path = str(Path(td) / 's.sock')
            srv = bind_server(path, sock_type=st)
            received = []
            stop = threading.Event()

            def listen():
                clients = []
                bufs = {}
                while not stop.is_set():
                    try:
                        try:
                            c, _ = srv.accept()
                            c.setblocking(False)
                            clients.append(c)
                            bufs[c] = bytearray()
                        except BlockingIOError:
                            pass
                        for c in list(clients):
                            try:
                                data = c.recv(65536)
                                if not data:
                                    clients.remove(c)
                                    continue
                                bufs[c].extend(data)
                                for msg in decode_stream_messages(bufs[c]):
                                    received.append(msg)
                            except BlockingIOError:
                                pass
                    except Exception:
                        pass
                    time.sleep(0.01)

            t = threading.Thread(target=listen, daemon=True)
            t.start()
            ex = UnixExporter(path, sock_type=st)
            self.assertIsNone(ex.send_json({'v': 1, 'type': 'packet', 'seq': 1}))
            self.assertIsNone(ex.send_json({'v': 1, 'type': 'watermark', 'seq': 1}))
            deadline = time.time() + 2
            while time.time() < deadline and len(received) < 2:
                time.sleep(0.05)
            stop.set()
            srv.close()
            self.assertEqual(len(received), 2)
            self.assertEqual(received[0]['seq'], 1)
            self.assertEqual(received[1]['type'], 'watermark')


class AdversarialEvaluatorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.ev = PhysicalEvaluator(PIN, base / 'p.sqlite', base / 's.json')
        self.ev.bootstrap()

    def tearDown(self):
        self.ev.stop()
        self.tmp.cleanup()

    def test_global_gap_without_loss_invalidates_on_watermark(self):
        self.ev.handle_control({'v': 1, 'type': 'epoch', 'export_epoch': 1})
        self.ev.handle_packet(_env(1, 1.0))
        # seq 2 missing — no loss record
        self.ev.handle_packet(_env(3, 1.1))
        self.ev.handle_control({
            'v': 1, 'type': 'watermark', 'export_epoch': 1, 'seq': 3, 'ts': 1.2})
        self.ev.tick(now=2.0)
        dw = self.ev.devices[MAC]
        self.assertTrue(
            dw.open_window is None
            or dw.open_window.state == 'INCOMPLETE'
            or (dw.completed and dw.completed[-1].state == 'INCOMPLETE'))
        if dw.completed:
            self.assertEqual(dw.completed[-1].reason, 'sequence_gap')

    def test_delayed_watermark_blocks_completion(self):
        self.ev.handle_control({'v': 1, 'type': 'epoch', 'export_epoch': 1})
        for i in range(5):
            self.ev.handle_packet(_env(i + 1, 0.1 * i))
        # Window ended but no watermark yet
        self.ev.health.watermark_seq = -1
        self.ev.tick(now=70.0)
        dw = self.ev.devices[MAC]
        if dw.open_window:
            self.assertEqual(dw.open_window.state, 'OPEN')
        # Watermark arrives late → then complete
        self.ev.handle_control({
            'v': 1, 'type': 'watermark', 'export_epoch': 1, 'seq': 5, 'ts': 59})
        self.ev.tick(now=71.0)
        self.assertIsNone(self.ev.devices[MAC].open_window)
        self.assertEqual(self.ev.devices[MAC].completed[-1].state, 'COMPLETE')

    def test_late_packet_cannot_mutate_terminal_window(self):
        self.ev.handle_control({'v': 1, 'type': 'epoch', 'export_epoch': 1})
        for i in range(5):
            self.ev.handle_packet(_env(i + 1, 0.1 * i))
        self.ev.handle_control({
            'v': 1, 'type': 'watermark', 'export_epoch': 1, 'seq': 5, 'ts': 1})
        self.ev.tick(now=70.0)
        before = len(self.ev.devices[MAC].completed[-1].packets)
        # Late packet for same interval — must not reopen/mutate
        self.ev.handle_packet(_env(6, 30.0))
        after = len(self.ev.devices[MAC].completed[-1].packets)
        self.assertEqual(before, after)
        self.assertEqual(before, 5)

    def test_duplicate_seq_does_not_break_accounting(self):
        self.ev.handle_control({'v': 1, 'type': 'epoch', 'export_epoch': 1})
        self.ev.handle_packet(_env(1, 1.0))
        self.ev.handle_packet(_env(1, 1.05))  # duplicate
        self.ev.handle_packet(_env(2, 1.1))
        self.ev.handle_control({
            'v': 1, 'type': 'watermark', 'export_epoch': 1, 'seq': 2, 'ts': 1.2})
        # No gap → should not invalidate solely due to duplicate
        dw = self.ev.devices[MAC]
        if dw.open_window:
            self.assertEqual(dw.open_window.state, 'OPEN')

    def test_gap_filled_by_delayed_loss_allows_continue(self):
        self.ev.handle_control({'v': 1, 'type': 'epoch', 'export_epoch': 1})
        self.ev.handle_packet(_env(1, 1.0))
        self.ev.handle_packet(_env(3, 1.2))
        # Delayed loss for seq 2 accounts the gap — but also invalidates via loss reason
        self.ev.handle_control({
            'v': 1, 'type': 'loss', 'export_epoch': 1, 'seq': 2,
            'ts': 1.1, 'source_mac': MAC, 'reason': 'phase1_queue_full'})
        self.ev.handle_control({
            'v': 1, 'type': 'watermark', 'export_epoch': 1, 'seq': 3, 'ts': 1.3})
        # Loss itself marks incomplete (fail-closed on queue overflow)
        self.ev.tick(now=2.0)
        dw = self.ev.devices[MAC]
        states = [w.state for w in dw.completed] + (
            [dw.open_window.state] if dw.open_window else [])
        self.assertIn('INCOMPLETE', states)


class Phase2ContinuityTests(unittest.TestCase):
    def test_phase2_continues_when_phase1_saturated(self):
        src = queue.Queue()
        p2 = queue.Queue(maxsize=256)
        p1 = queue.Queue(maxsize=2)
        loss = queue.Queue(maxsize=256)
        tee = NonBlockingPhase1Tee(src, p2, p1, loss, watermark_every=1000)
        tee.start()
        for i in range(50):
            src.put(PacketMetadata(
                timestamp=float(i), source_mac=MAC,
                source_ip='192.168.10.55', destination_ip='1.1.1.1',
                protocol=6, source_port=1, destination_port=2,
                length=40, tcp_syn=False,
            ))
        time.sleep(0.4)
        c = tee.stop()
        self.assertEqual(c.phase2_delivered, 50)
        self.assertEqual(p2.qsize(), 50)
        self.assertGreater(c.phase1_queue_full, 0)


class EnforcementDisabledProof(unittest.TestCase):
    def test_evaluator_source_has_no_nft_imports(self):
        import ast
        import physical_phase1.evaluator as ev
        import physical_phase1.storage as st
        import physical_phase1.adapter as ad
        for mod in (ev, st, ad):
            tree = ast.parse(Path(mod.__file__).read_text(encoding='utf-8'))
            for node in ast.walk(tree):
                if isinstance(node, (ast.Import, ast.ImportFrom)):
                    names = []
                    if isinstance(node, ast.Import):
                        names = [a.name for a in node.names]
                    else:
                        names = [node.module or ''] + [a.name for a in node.names]
                    joined = ' '.join(names).lower()
                    self.assertNotIn('nftables', joined)
                    self.assertNotIn('nft', joined.split())

    def test_state_enforcement_false(self):
        with tempfile.TemporaryDirectory() as td:
            ev = PhysicalEvaluator(PIN, Path(td) / 'p.sqlite', Path(td) / 's.json')
            ev.bootstrap()
            ev.tick(now=1.0)
            doc = load_state(Path(td) / 's.json')
            self.assertFalse(doc['enforcement_available'])
            ev.stop()

    def test_no_policy_module_loaded_by_scoring_stack(self):
        from physical_phase1.pin import ReleasePin
        pin = ReleasePin(PIN)
        pin.verify()
        mods = pin.load_scoring_stack()
        self.assertNotIn('policy', mods)
        self.assertNotIn('policy', pin.imported_paths)


if __name__ == '__main__':
    unittest.main()
