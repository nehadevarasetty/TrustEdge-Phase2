"""Stage 5.2: wire real host runtime build_pi_runtime to Stage 5.1 tee.

Uses real modules from the canonical host runtime
(`/Users/nihaarikapv/cursor/trustedge-phase2-nihaarika/src`) and real
``capture.collector.PacketMetadata``. Does **not** open AF_PACKET or touch
network interfaces. Synthetic fixtures only.
"""
from __future__ import annotations

import os
import queue
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

HOST_SRC = Path('/Users/nihaarikapv/cursor/trustedge-phase2-nihaarika/src')
INTEGRATION = Path(__file__).resolve().parents[1]

# Host runtime first, then integration (host_capture).
for p in (str(HOST_SRC), str(INTEGRATION)):
    if p not in sys.path:
        sys.path.insert(0, p)


from capture.collector import PacketMetadata  # noqa: E402
from host_capture.config import phase1_export_enabled  # noqa: E402
from runtime.phase1_export import wire_phase1_export  # noqa: E402
from runtime import pi_service  # noqa: E402


def _pkt(mac='aa:bb:cc:dd:ee:01', ts=1.0, syn=False, proto=6, sport=1234, dport=80):
    return PacketMetadata(
        timestamp=ts,
        source_mac=mac,
        source_ip='192.168.10.10',
        destination_ip='8.8.8.8',
        protocol=proto,
        source_port=sport,
        destination_port=dport,
        length=60,
        tcp_syn=syn,
        dns_label=None,
        dns_response=False,
        dns_nxdomain=False,
    )


class _FakeCapture:
    """Stand-in for LinuxAFPacketCapture — no AF_PACKET."""

    def __init__(self, interface: str, output: queue.Queue) -> None:
        self.interface = interface
        self.output = output
        self.started = False
        self.stopped = False
        self.dropped_packets = 0

    def start(self) -> None:
        self.started = True

    def stop(self, timeout_seconds: float = 5.0) -> None:
        self.stopped = True

    def health(self):
        from capture.backends import CaptureHealth
        return CaptureHealth(
            True, 'fake', 'ok', 0, 0, self.output.qsize(), self.output.maxsize,
            None, None, interface=self.interface, admin_up=True, carrier=True,
            interface_present=True, rate_measured=False,
        )

    def capabilities(self):
        from capture.backends import CaptureCapabilities
        return CaptureCapabilities('fake', False, True, True, 'test', 'none')


class ConfigKillSwitchTests(unittest.TestCase):
    def test_default_off(self):
        self.assertFalse(phase1_export_enabled({}))

    def test_explicit_false_values(self):
        for v in ('0', 'false', 'FALSE', 'no', 'off', ''):
            self.assertFalse(phase1_export_enabled({'TRUSTEDGE_PHASE1_EXPORT': v}), v)

    def test_invalid_fail_closed(self):
        self.assertFalse(phase1_export_enabled({'TRUSTEDGE_PHASE1_EXPORT': 'maybe'}))
        self.assertFalse(phase1_export_enabled({'TRUSTEDGE_PHASE1_EXPORT': '2'}))

    def test_truthy(self):
        for v in ('1', 'true', 'YES', 'on'):
            self.assertTrue(phase1_export_enabled({'TRUSTEDGE_PHASE1_EXPORT': v}), v)


class ExportDisabledWireTests(unittest.TestCase):
    def test_shared_queue_no_tee_workers(self):
        src, p2, handle = wire_phase1_export(
            packet_queue_size=64,
            environ={'TRUSTEDGE_PHASE1_EXPORT': '0'},
        )
        self.assertIs(src, p2)
        self.assertFalse(handle.enabled)
        self.assertIsNone(getattr(handle, 'tee', None) or None)
        handle.start()  # no-op
        pkt = _pkt()
        src.put_nowait(pkt)
        self.assertIs(p2.get_nowait(), pkt)
        self.assertEqual(handle.stop()['enabled'], False)


class ExportEnabledWireTests(unittest.TestCase):
    def test_tee_delivers_same_object_to_phase2(self):
        with tempfile.TemporaryDirectory() as td:
            env = {
                'TRUSTEDGE_PHASE1_EXPORT': '1',
                'TRUSTEDGE_PHASE1_INTEGRATION_ROOT': str(INTEGRATION),
                'TRUSTEDGE_PHASE1_PACKET_SOCK': str(Path(td) / 'p.sock'),
                'TRUSTEDGE_PHASE1_CONTROL_SOCK': str(Path(td) / 'c.sock'),
            }
            src, p2, handle = wire_phase1_export(
                packet_queue_size=64, environ=env,
                packet_sock=env['TRUSTEDGE_PHASE1_PACKET_SOCK'],
                control_sock=env['TRUSTEDGE_PHASE1_CONTROL_SOCK'],
            )
            self.assertIsNot(src, p2)
            self.assertTrue(handle.enabled)
            handle.start()
            pkt = _pkt(ts=2.0, syn=True)
            src.put_nowait(pkt)
            got = None
            deadline = time.time() + 2
            while time.time() < deadline:
                try:
                    got = p2.get_nowait()
                    break
                except queue.Empty:
                    time.sleep(0.02)
            handle.stop()
            self.assertIs(got, pkt)
            self.assertEqual(got.source_mac, 'aa:bb:cc:dd:ee:01')
            self.assertTrue(got.tcp_syn)


class Phase2ParityTests(unittest.TestCase):
    """Same fixtures: export off vs on → Phase 2 receives identical object sequence."""

    def _drain(self, q, n, timeout=3.0):
        out = []
        deadline = time.time() + timeout
        while len(out) < n and time.time() < deadline:
            try:
                out.append(q.get_nowait())
            except queue.Empty:
                time.sleep(0.02)
        return out

    def test_parity_disabled_vs_enabled(self):
        fixtures = [_pkt(mac=f'aa:bb:cc:dd:ee:{i:02x}', ts=float(i)) for i in range(1, 11)]

        # Disabled: direct shared queue (baseline Phase 2 topology).
        src0, p20, h0 = wire_phase1_export(
            packet_queue_size=64, environ={'TRUSTEDGE_PHASE1_EXPORT': '0'})
        for pkt in fixtures:
            src0.put_nowait(pkt)
        seq0 = self._drain(p20, len(fixtures))
        h0.stop()

        with tempfile.TemporaryDirectory() as td:
            env = {
                'TRUSTEDGE_PHASE1_EXPORT': '1',
                'TRUSTEDGE_PHASE1_INTEGRATION_ROOT': str(INTEGRATION),
            }
            src1, p21, h1 = wire_phase1_export(
                packet_queue_size=64, environ=env,
                packet_sock=str(Path(td) / 'p.sock'),
                control_sock=str(Path(td) / 'c.sock'),
            )
            h1.start()
            for pkt in fixtures:
                src1.put_nowait(pkt)
            seq1 = self._drain(p21, len(fixtures))
            h1.stop()

        self.assertEqual(len(seq0), len(fixtures))
        self.assertEqual(len(seq1), len(fixtures))
        for a, b in zip(seq0, seq1):
            self.assertEqual(a.source_mac, b.source_mac)
            self.assertEqual(a.timestamp, b.timestamp)
            self.assertEqual(a.tcp_syn, b.tcp_syn)
            self.assertEqual(a.length, b.length)


class FailureIsolationTests(unittest.TestCase):
    def test_phase1_queue_full_phase2_continues(self):
        with tempfile.TemporaryDirectory() as td:
            env = {
                'TRUSTEDGE_PHASE1_EXPORT': '1',
                'TRUSTEDGE_PHASE1_INTEGRATION_ROOT': str(INTEGRATION),
                'TRUSTEDGE_PHASE1_QUEUE_MAXSIZE': '2',
            }
            src, p2, handle = wire_phase1_export(
                packet_queue_size=256, environ=env,
                packet_sock=str(Path(td) / 'p.sock'),
                control_sock=str(Path(td) / 'c.sock'),
            )
            handle.start()
            # Do not drain phase1 exporter path — fill phase1 via tee.
            n = 40
            for i in range(n):
                src.put_nowait(_pkt(ts=float(i)))
            time.sleep(0.35)
            got = []
            while not p2.empty():
                got.append(p2.get_nowait())
            snap = handle.tee.snapshot()
            handle.stop()
            self.assertEqual(len(got), n)
            self.assertEqual(snap.phase2_delivered, n)
            self.assertGreater(snap.phase1_queue_full, 0)


class BuildPiRuntimeIntegrationTests(unittest.TestCase):
    def _minimal_config(self, tmp: Path):
        cfg = tmp / 'cfg.toml'
        cfg.write_text(
            '[network]\n'
            'lan_interface = "lo"\n'
            'wan_interface = "eth0"\n'
            'lan_subnet = "192.168.10.0/24"\n'
            'lan_ip = "192.168.10.1"\n',
            encoding='utf-8',
        )
        # cascade may be required — create empty-ish toml if loader needs file
        return pi_service.NetworkConfig(
            'lo', 'eth0', '192.168.10.0/24', '192.168.10.1', cfg)

    def test_build_disabled_shares_queues(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            config = self._minimal_config(tmp)
            # Avoid loading real artifacts / nft — mock orchestrator factory.
            with mock.patch.object(
                pi_service.RuntimeOrchestrator, 'from_artifacts',
            ) as from_art:
                fake = mock.Mock()
                from_art.return_value = fake
                with mock.patch.object(pi_service, 'load_cascade_policy', return_value=None):
                    with mock.patch.object(pi_service, 'TrustEngineV1', return_value=mock.Mock()):
                        with mock.patch.object(pi_service, 'NftablesAdapter', return_value=mock.Mock()):
                            with mock.patch.object(pi_service, 'artifact_paths', return_value=mock.Mock()):
                                rt = pi_service.build_pi_runtime(
                                    config=config,
                                    artifact_directory=tmp,
                                    snapshot_path=tmp / 'snap.json',
                                    capture_factory=_FakeCapture,
                                    environ={'TRUSTEDGE_PHASE1_EXPORT': '0'},
                                )
                self.assertFalse(rt.phase1_export_enabled)
                self.assertFalse(rt.phase1_export.enabled)
                # capture and feature engine share queue
                cap = from_art.call_args.kwargs['capture']
                eng = from_art.call_args.kwargs['feature_engine']
                self.assertIs(cap.output, eng.input_queue)

    def test_build_enabled_separates_queues(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            config = self._minimal_config(tmp)
            env = {
                'TRUSTEDGE_PHASE1_EXPORT': '1',
                'TRUSTEDGE_PHASE1_INTEGRATION_ROOT': str(INTEGRATION),
                'TRUSTEDGE_PHASE1_PACKET_SOCK': str(tmp / 'p.sock'),
                'TRUSTEDGE_PHASE1_CONTROL_SOCK': str(tmp / 'c.sock'),
            }
            with mock.patch.object(
                pi_service.RuntimeOrchestrator, 'from_artifacts',
            ) as from_art:
                from_art.return_value = mock.Mock()
                with mock.patch.object(pi_service, 'load_cascade_policy', return_value=None):
                    with mock.patch.object(pi_service, 'TrustEngineV1', return_value=mock.Mock()):
                        with mock.patch.object(pi_service, 'NftablesAdapter', return_value=mock.Mock()):
                            with mock.patch.object(pi_service, 'artifact_paths', return_value=mock.Mock()):
                                rt = pi_service.build_pi_runtime(
                                    config=config,
                                    artifact_directory=tmp,
                                    snapshot_path=tmp / 'snap.json',
                                    capture_factory=_FakeCapture,
                                    environ=env,
                                )
                self.assertTrue(rt.phase1_export_enabled)
                cap = from_art.call_args.kwargs['capture']
                eng = from_art.call_args.kwargs['feature_engine']
                self.assertIsNot(cap.output, eng.input_queue)

    def test_serve_export_start_failure_phase2_still_starts(self):
        runtime = mock.Mock()
        runtime.status.state = 'running'
        runtime.phase1_export_enabled = True

        class Boom:
            enabled = True

            def start(self):
                raise RuntimeError('socket refused')

            def stop(self):
                return {}

        runtime.phase1_export = Boom()
        # Immediate stop
        stop = threading.Event()
        stop.set()
        code = pi_service.serve(runtime, stop_event=stop, poll_seconds=0.01)
        runtime.start.assert_called_once()
        runtime.stop.assert_called_once()
        self.assertIn(code, (0, 1))


class EnforcementIsolationTests(unittest.TestCase):
    def test_phase1_export_module_has_no_nftables(self):
        import ast
        path = HOST_SRC / 'runtime' / 'phase1_export.py'
        tree = ast.parse(path.read_text(encoding='utf-8'))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    self.assertNotIn('nft', a.name.lower())
            if isinstance(node, ast.ImportFrom):
                self.assertNotIn('nft', (node.module or '').lower())
                self.assertNotIn('enforcement', (node.module or '').lower())

    def test_export_cannot_enable_enforcement(self):
        # Serve path never sets enforcement; attribute check on wire handle.
        src, p2, handle = wire_phase1_export(
            packet_queue_size=8, environ={'TRUSTEDGE_PHASE1_EXPORT': '0'})
        self.assertFalse(hasattr(handle, 'enforcement_available') and handle.enforcement_available)


if __name__ == '__main__':
    unittest.main()
