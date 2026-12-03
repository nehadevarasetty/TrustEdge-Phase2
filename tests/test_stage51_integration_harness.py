"""End-to-end local harness: synthetic PacketMetadata → tee → evaluator → JSON → views.

TEST DATA ONLY — not live eth1 / AF_PACKET validation.
When TRUSTEDGE_HOST_RUNTIME_SRC is set (or the known sibling path exists), also
exercises the real host ``capture.collector.PacketMetadata`` class as the boundary.
"""
from __future__ import annotations

import importlib
import json
import os
import queue
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

from host_capture.metadata import PacketMetadata as LocalPacketMetadata
from host_capture.runtime_wire import wire_capture_queues
from host_capture.tee import NonBlockingPhase1Tee
from physical_phase1.evaluator import PhysicalEvaluator, BASELINE_REQUIRED
from physical_phase1.state import load_state
from trustedge.physical_phase1_views import physical_phase1_views

ROOT = Path(__file__).resolve().parents[1]
PIN = ROOT / 'artifacts' / 'phase1-release-pin'

CANDIDATE_HOST_RUNTIME = [
    Path(os.environ['TRUSTEDGE_HOST_RUNTIME_SRC'])
    if os.environ.get('TRUSTEDGE_HOST_RUNTIME_SRC') else None,
    Path('/Users/nihaarikapv/cursor/trustedge-phase2-nihaarika/src'),
    Path('/Users/nihaarikapv/cursor/trustedge-pi-metadata-retention/src'),
    Path('/Users/nihaarikapv/trustedge-deploy/src'),
]


def _find_host_runtime() -> Path | None:
    for p in CANDIDATE_HOST_RUNTIME:
        if p and (p / 'capture' / 'collector.py').is_file() and (p / 'runtime' / 'pi_service.py').is_file():
            return p
    return None


def _synth(mac, ts, syn=False, ip='192.168.10.60'):
    return LocalPacketMetadata(
        timestamp=ts, source_mac=mac, source_ip=ip, destination_ip='8.8.8.8',
        protocol=6, source_port=50000, destination_port=443, length=60, tcp_syn=syn,
    )


class IntegrationHarnessTests(unittest.TestCase):
    """SYNTHETIC FIXTURES ONLY — labels test data clearly."""

    def test_full_path_two_macs_to_dashboard_views(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            db = base / 'physical.sqlite'
            state = base / 'physical-phase1-state.json'
            devices = base / 'devices.json'
            devices.write_text(json.dumps({
                'devices': [
                    {'mac': 'aa:bb:cc:dd:ee:01', 'ip': '192.168.10.60', 'name': 'cam-test'},
                    {'mac': 'aa:bb:cc:dd:ee:02', 'ip': '192.168.10.61', 'name': 'bulb-test'},
                ]
            }), encoding='utf-8')

            # In-process path (no AF_UNIX): tee → drain envelopes into evaluator.
            src = queue.Queue()
            p2 = queue.Queue(maxsize=4096)
            p1 = queue.Queue(maxsize=4096)
            loss = queue.Queue(maxsize=4096)
            tee = NonBlockingPhase1Tee(src, p2, p1, loss, watermark_every=5)
            ev = PhysicalEvaluator(PIN, db, state)
            ev.bootstrap()
            tee.start()

            macs = ['aa:bb:cc:dd:ee:01', 'aa:bb:cc:dd:ee:02']
            # One incomplete window (3 packets) + enough for 1 complete baseline window each
            for mac, ip in zip(macs, ['192.168.10.60', '192.168.10.61']):
                for i in range(3):
                    src.put(_synth(mac, 1.0 + i * 0.1, ip=ip))
            time.sleep(0.15)
            # Drain and feed evaluator for first burst
            while not p1.empty() or not loss.empty():
                while not loss.empty():
                    ev.handle_control(loss.get_nowait())
                while not p1.empty():
                    ev.handle_packet(p1.get_nowait())
            # Watermark without completing enough packets → later incomplete
            last = tee.snapshot().last_seq
            ev.handle_control({
                'v': 1, 'type': 'watermark', 'export_epoch': 1, 'seq': last, 'ts': 2.0})
            ev.tick(now=70.0)

            # Fresh windows with ≥5 packets each for baseline progress
            for w in range(2):
                start = 120.0 + w * 60
                for mac, ip in zip(macs, ['192.168.10.60', '192.168.10.61']):
                    for i in range(5):
                        src.put(_synth(mac, start + i * 0.2, ip=ip))
                time.sleep(0.2)
                while not p1.empty() or not loss.empty():
                    while not loss.empty():
                        ev.handle_control(loss.get_nowait())
                    while not p1.empty():
                        ev.handle_packet(p1.get_nowait())
                last = tee.snapshot().last_seq
                ev.handle_control({
                    'v': 1, 'type': 'watermark', 'export_epoch': 1,
                    'seq': last, 'ts': start + 59})
                ev.tick(now=start + 70)

            # Phase 2 received everything
            self.assertGreaterEqual(p2.qsize(), 3 * 2 + 2 * 2 * 5)
            tee.stop()
            ev.tick(now=400.0)
            doc = load_state(state)
            self.assertEqual(doc['schema'], 'physical-phase1-state-v1')
            self.assertFalse(doc['enforcement_available'])
            self.assertTrue(doc['release_pin']['ok'])

            bundle = physical_phase1_views(str(state), str(devices))
            self.assertIsNotNone(bundle)
            self.assertFalse(bundle['enforcement_available'])
            ips = {d['ip'] for d in bundle['devices']}
            self.assertEqual(ips, {'192.168.10.60', '192.168.10.61'})
            for d in bundle['devices']:
                self.assertEqual(d['flag_fidelity'], 'syn_only')
                self.assertEqual(d['packet_size_semantics'], 'ipv4_total_length')
                self.assertFalse(d['enforcement_available'])
                self.assertGreaterEqual(d['incomplete_window_count'], 0)
            ev.stop()

    def test_kill_switch_off_phase2_only_topology(self):
        src, p2, handle = wire_capture_queues(environ={'TRUSTEDGE_PHASE1_EXPORT': '0'})
        self.assertIs(src, p2)
        src.put(_synth('aa:bb:cc:dd:ee:99', 1.0))
        self.assertEqual(p2.get_nowait().source_mac, 'aa:bb:cc:dd:ee:99')
        self.assertFalse(handle.enabled)


class HostRuntimeBoundaryTests(unittest.TestCase):
    """Uses real host PacketMetadata class when sibling runtime source is present."""

    @classmethod
    def setUpClass(cls):
        cls.host_src = _find_host_runtime()
        cls.host_available = cls.host_src is not None
        cls.HostPacket = None
        cls.pi_service_path = None
        if cls.host_available:
            # Load collector without polluting installed trustedge package.
            sys.path.insert(0, str(cls.host_src))
            try:
                # Prefer fresh import of capture.collector from host tree.
                if 'capture.collector' in sys.modules:
                    del sys.modules['capture.collector']
                if 'capture' in sys.modules:
                    # May conflict — only proceed if capture points at host.
                    pass
                mod = importlib.import_module('capture.collector')
                cls.HostPacket = mod.PacketMetadata
                cls.pi_service_path = cls.host_src / 'runtime' / 'pi_service.py'
            except Exception as exc:
                cls.host_available = False
                cls._import_error = exc

    def test_host_runtime_discovery_documented(self):
        # Always records discovery outcome (pass either way with clear assertion).
        if self.host_available:
            self.assertTrue(self.pi_service_path.is_file())
            text = self.pi_service_path.read_text(encoding='utf-8')
            self.assertIn('LinuxAFPacketCapture', text)
            self.assertIn('SlidingFeatureEngine', text)
            # Stage 5.2: canonical host runtime is wired for optional Phase 1 export.
            self.assertIn('TRUSTEDGE_PHASE1_EXPORT', text)
            self.assertIn('wire_phase1_export', text)
            self.assertIn('phase1_export', text)
        else:
            self.skipTest(
                'Host runtime source unavailable locally; production wire BLOCKED. '
                f'Checked: {[str(p) for p in CANDIDATE_HOST_RUNTIME if p]}')

    def test_tee_accepts_real_host_packetmetadata(self):
        if not self.host_available:
            self.skipTest('host runtime unavailable')
        src = queue.Queue()
        p2 = queue.Queue(maxsize=64)
        p1 = queue.Queue(maxsize=64)
        loss = queue.Queue(maxsize=64)
        tee = NonBlockingPhase1Tee(src, p2, p1, loss, watermark_every=100)
        tee.start()
        pkt = self.HostPacket(
            timestamp=1.0,
            source_mac='aa:bb:cc:dd:ee:77',
            source_ip='192.168.10.77',
            destination_ip='1.1.1.1',
            protocol=6,
            source_port=1234,
            destination_port=80,
            length=40,
            tcp_syn=True,
            dns_label=None,
            dns_response=False,
            dns_nxdomain=False,
        )
        src.put(pkt)
        time.sleep(0.15)
        c = tee.stop()
        self.assertEqual(c.phase2_delivered, 1)
        got = p2.get_nowait()
        self.assertIs(got, pkt)  # Phase 2 receives exact host object
        env = p1.get_nowait()
        self.assertEqual(env['seq'], 1)
        self.assertEqual(env['source_mac'], 'aa:bb:cc:dd:ee:77')
        self.assertTrue(env['tcp_syn'])

    def test_wire_enabled_preserves_phase2_object_identity(self):
        if not self.host_available:
            self.skipTest('host runtime unavailable')
        with tempfile.TemporaryDirectory() as td:
            pkt_sock = str(Path(td) / 'p.sock')
            ctl_sock = str(Path(td) / 'c.sock')
            src, p2, handle = wire_capture_queues(
                environ={'TRUSTEDGE_PHASE1_EXPORT': '1'},
                packet_sock=pkt_sock,
                control_sock=ctl_sock,
                source_maxsize=64,
                phase2_maxsize=64,
            )
            handle.start()
            pkt = self.HostPacket(
                timestamp=2.0, source_mac='aa:bb:cc:dd:ee:88',
                source_ip='192.168.10.88', destination_ip='8.8.8.8',
                protocol=17, source_port=53, destination_port=53,
                length=60, tcp_syn=False, dns_label='x', dns_response=False,
                dns_nxdomain=False,
            )
            src.put(pkt)
            deadline = time.time() + 2
            got = None
            while time.time() < deadline:
                try:
                    got = p2.get_nowait()
                    break
                except queue.Empty:
                    time.sleep(0.05)
            handle.stop()
            self.assertIs(got, pkt)


if __name__ == '__main__':
    unittest.main()
