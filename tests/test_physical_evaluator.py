"""D2–D4: evaluator windows, watermarks, baseline, pin, incomplete isolation."""
from __future__ import annotations

import tempfile
import time
import unittest
from pathlib import Path

from physical_phase1.evaluator import PhysicalEvaluator, BASELINE_REQUIRED
from physical_phase1.pin import ReleasePin, PinVerificationError
from physical_phase1.state import load_state


ROOT = Path(__file__).resolve().parents[1]
PIN = ROOT / 'artifacts' / 'phase1-release-pin'
MAC = 'aa:bb:cc:dd:ee:10'


def _pkt(seq, ts, epoch=1, mac=MAC, syn=False):
    return {
        'v': 1, 'type': 'packet', 'export_epoch': epoch, 'seq': seq,
        'ts': ts, 'source_mac': mac,
        'source_ip': '192.168.10.50', 'destination_ip': '8.8.8.8',
        'protocol': 6, 'source_port': 40000 + seq, 'destination_port': 443,
        'length': 60, 'tcp_syn': syn,
    }


class PinTests(unittest.TestCase):
    def test_verify_and_import_paths(self):
        pin = ReleasePin(PIN)
        m = pin.verify()
        self.assertTrue(m['ok'])
        mods = pin.load_scoring_stack()
        self.assertIn('detection', pin.imported_paths)
        self.assertTrue(pin.imported_paths['detection'].endswith(
            'artifacts/phase1-release-pin/trustedge/detection.py'))
        self.assertIsNotNone(mods['features'].Packet)

    def test_mismatch_fails_closed(self):
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / 'trustedge'
            bad.mkdir()
            (bad / '__init__.py').write_text('', encoding='utf-8')
            for name in ('detection.py', 'simulation.py', 'trust.py', 'features.py',
                         'signatures.py', 'service.py', 'registry.py', 'storage.py'):
                (bad / name).write_text('# wrong\n', encoding='utf-8')
            pin = ReleasePin(td)
            with self.assertRaises(PinVerificationError):
                pin.verify()


class EvaluatorWindowTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.db = base / 'p.sqlite'
        self.state = base / 'state.json'
        self.ev = PhysicalEvaluator(PIN, self.db, self.state)
        self.ev.bootstrap()

    def tearDown(self):
        self.ev.stop()
        self.tmp.cleanup()

    def _fill_window(self, start_ts, epoch=1, n=5, seq0=1):
        for i in range(n):
            self.ev.handle_packet(_pkt(seq0 + i, start_ts + i * 0.1, epoch=epoch))
        last = seq0 + n - 1
        self.ev.handle_control({
            'v': 1, 'type': 'watermark', 'export_epoch': epoch,
            'seq': last, 'ts': start_ts + 59,
        })
        return last

    def test_incomplete_without_watermark(self):
        self._fill_window(0.0, n=5, seq0=1)
        # Clear watermark so completion cannot proceed.
        self.ev.health.watermark_seq = -1
        self.ev.tick(now=70.0)
        dw = self.ev.devices[MAC]
        # Still OPEN or incomplete due to missing watermark — not COMPLETE.
        if dw.open_window:
            self.assertNotEqual(dw.open_window.state, 'COMPLETE')
        else:
            self.assertTrue(dw.completed)
            self.assertNotEqual(dw.completed[-1].state, 'COMPLETE')

    def test_complete_requires_watermark_and_min_packets(self):
        self.ev.handle_control({'v': 1, 'type': 'epoch', 'export_epoch': 1})
        last = self._fill_window(0.0, n=5, seq0=1)
        self.assertEqual(self.ev.health.watermark_seq, last)
        self.ev.tick(now=70.0)
        dw = self.ev.devices[MAC]
        self.assertIsNone(dw.open_window)
        self.assertEqual(dw.completed[-1].state, 'COMPLETE')
        self.assertEqual(self.ev.storage.get_device(MAC)['baseline_count'], 1)

    def test_insufficient_packets_incomplete_no_baseline(self):
        self.ev.handle_control({'v': 1, 'type': 'epoch', 'export_epoch': 1})
        for i in range(3):
            self.ev.handle_packet(_pkt(i + 1, 0.1 * i))
        self.ev.handle_control({
            'v': 1, 'type': 'watermark', 'export_epoch': 1, 'seq': 3, 'ts': 1.0})
        self.ev.tick(now=70.0)
        dw = self.ev.devices[MAC]
        self.assertEqual(dw.completed[-1].state, 'INCOMPLETE')
        self.assertEqual(dw.completed[-1].reason, 'insufficient_packets')
        self.assertEqual(self.ev.storage.get_device(MAC)['baseline_count'], 0)

    def test_loss_invalidates_open_window(self):
        self.ev.handle_control({'v': 1, 'type': 'epoch', 'export_epoch': 1})
        self.ev.handle_packet(_pkt(1, 1.0))
        self.ev.handle_control({
            'v': 1, 'type': 'loss', 'export_epoch': 1, 'seq': 2,
            'ts': 1.1, 'source_mac': MAC, 'reason': 'phase1_queue_full',
        })
        dw = self.ev.devices[MAC]
        self.assertTrue(
            dw.open_window is None or dw.open_window.state == 'INCOMPLETE'
            or (dw.completed and dw.completed[-1].state == 'INCOMPLETE'))
        # Force close path
        self.ev.tick(now=70.0)
        row = self.ev.storage.get_device(MAC)
        self.assertGreaterEqual(row['incomplete_windows'], 1)

    def test_epoch_change_invalidates(self):
        self.ev.handle_control({'v': 1, 'type': 'epoch', 'export_epoch': 1})
        self.ev.handle_packet(_pkt(1, 1.0, epoch=1))
        self.ev.handle_control({
            'v': 1, 'type': 'epoch', 'export_epoch': 2, 'reason': 'exporter_restart'})
        self.ev.tick(now=2.0)
        dw = self.ev.devices.get(MAC)
        if dw and dw.completed:
            self.assertEqual(dw.completed[-1].state, 'INCOMPLETE')

    def test_ipc_disconnect_invalidates(self):
        self.ev.handle_control({'v': 1, 'type': 'epoch', 'export_epoch': 1})
        self.ev.handle_packet(_pkt(1, 1.0))
        self.ev.handle_control({
            'v': 1, 'type': 'loss', 'export_epoch': 1, 'seq': 1,
            'ts': 1.0, 'source_mac': '', 'reason': 'ipc_disconnect'})
        self.ev.tick(now=2.0)
        self.assertEqual(self.ev.health.status, 'degraded')

    def test_restart_cannot_revive_incomplete(self):
        self.ev.handle_control({'v': 1, 'type': 'epoch', 'export_epoch': 1})
        self.ev.handle_packet(_pkt(1, 1.0))
        self.ev.handle_control({
            'v': 1, 'type': 'loss', 'export_epoch': 1, 'seq': 2,
            'ts': 1.0, 'source_mac': MAC, 'reason': 'socket_send_failed'})
        self.ev.tick(now=70.0)
        before = self.ev.storage.get_device(MAC)['incomplete_windows']
        # New packets open a *new* window; prior incomplete stays terminal.
        self.ev.handle_packet(_pkt(10, 120.0))
        self.ev.tick(now=121.0)
        after = self.ev.storage.get_device(MAC)['incomplete_windows']
        self.assertGreaterEqual(after, before)

    def test_stale_after_180s(self):
        self.ev.handle_packet(_pkt(1, 1.0))
        self.ev.tick(now=200.0)
        self.assertTrue(self.ev.storage.get_device(MAC)['stale'])

    def test_state_json_published(self):
        self.ev.handle_packet(_pkt(1, 1.0))
        self.ev.tick(now=2.0)
        doc = load_state(self.state)
        self.assertEqual(doc['schema'], 'physical-phase1-state-v1')
        self.assertFalse(doc['enforcement_available'])
        self.assertTrue(doc['release_pin']['ok'])
        self.assertEqual(doc['flag_fidelity'], 'syn_only')

    def test_baseline_fifty_then_model(self):
        self.ev.handle_control({'v': 1, 'type': 'epoch', 'export_epoch': 1})
        seq = 1
        for w in range(BASELINE_REQUIRED):
            start = float(w * 60)
            for i in range(5):
                self.ev.handle_packet(_pkt(seq, start + i * 0.2, epoch=1))
                seq += 1
            self.ev.handle_control({
                'v': 1, 'type': 'watermark', 'export_epoch': 1,
                'seq': seq - 1, 'ts': start + 59})
            self.ev.tick(now=start + 70)
        row = self.ev.storage.get_device(MAC)
        self.assertGreaterEqual(row['baseline_count'], BASELINE_REQUIRED)
        self.assertFalse(row['learning'])
        self.assertTrue(row['model_ready'])
        self.assertIsNotNone(self.ev.storage.load_model(MAC))

    def test_incomplete_never_scores_or_mutates_trust(self):
        self.ev.handle_control({'v': 1, 'type': 'epoch', 'export_epoch': 1})
        # Force incomplete via loss mid-window with enough packets for scoring
        # if it were wrongly admitted.
        for i in range(8):
            self.ev.handle_packet(_pkt(i + 1, 0.1 * i))
        trust_before = self.ev._device_runtime[MAC]['trust']
        self.ev.handle_control({
            'v': 1, 'type': 'loss', 'export_epoch': 1, 'seq': 9,
            'ts': 1.0, 'source_mac': MAC, 'reason': 'phase1_queue_full'})
        self.ev.handle_control({
            'v': 1, 'type': 'watermark', 'export_epoch': 1, 'seq': 9, 'ts': 1.0})
        self.ev.tick(now=70.0)
        self.assertEqual(self.ev._device_runtime[MAC]['trust'], trust_before)
        self.assertEqual(self.ev.storage.get_device(MAC)['baseline_count'], 0)

    def test_interleaved_mac_global_seqs_can_complete(self):
        """Global export seqs are interleaved across MACs; per-MAC windows must still complete."""
        mac_b = 'aa:bb:cc:dd:ee:20'
        self.ev.handle_control({'v': 1, 'type': 'epoch', 'export_epoch': 1})
        # Alternate packets: odd seq → MAC, even → mac_b (5 each).
        seq = 1
        for i in range(5):
            self.ev.handle_packet(_pkt(seq, 0.1 * i, mac=MAC))
            seq += 1
            self.ev.handle_packet(_pkt(seq, 0.1 * i + 0.01, mac=mac_b))
            seq += 1
        self.ev.handle_control({
            'v': 1, 'type': 'watermark', 'export_epoch': 1,
            'seq': seq - 1, 'ts': 59})
        self.ev.tick(now=70.0)
        for mac in (MAC, mac_b):
            dw = self.ev.devices[mac]
            self.assertIsNone(dw.open_window)
            self.assertEqual(dw.completed[-1].state, 'COMPLETE', mac)
            self.assertEqual(dw.completed[-1].reason, 'complete', mac)
            self.assertNotEqual(dw.completed[-1].reason, 'sequence_gap', mac)

    def test_gap_invalidates_once_then_later_window_can_complete(self):
        """After a one-time seq hole, expected_next_seq must advance so later windows recover."""
        self.ev.handle_control({'v': 1, 'type': 'epoch', 'export_epoch': 1})
        self.ev.handle_packet(_pkt(1, 0.0))
        self.ev.handle_packet(_pkt(3, 0.1))  # hole at 2 → invalidate open window
        # New window boundary after prior incomplete closed by tick/invalidate.
        self.ev.tick(now=1.0)
        for i in range(5):
            self.ev.handle_packet(_pkt(10 + i, 60.0 + 0.1 * i))
        self.ev.handle_control({
            'v': 1, 'type': 'watermark', 'export_epoch': 1, 'seq': 14, 'ts': 119})
        self.ev.tick(now=130.0)
        dw = self.ev.devices[MAC]
        completes = [w for w in dw.completed if w.state == 'COMPLETE']
        self.assertTrue(completes, 'expected a COMPLETE window after gap recovery')
        self.assertEqual(completes[-1].reason, 'complete')


class SafetyTests(unittest.TestCase):
    def test_no_nftables_in_physical_evaluator_imports(self):
        """Evaluator must not import or invoke live nft/nftables enforcement.

        Uses AST import/call analysis (not raw substring scan) so comments such
        as "never mutates nftables here" do not false-positive. Importing the
        armed dry-run planner (build_plan / persist_plan) remains allowed.
        """
        import physical_phase1.evaluator as ev
        from tests.helpers.ast_imports import (
            assert_module_has_no_nft_enforcement,
            imported_module_names,
            prohibited_calls_present,
            prohibited_imports_present,
        )
        import ast

        path = Path(ev.__file__)
        assert_module_has_no_nft_enforcement(
            path, allow_enforcement_planner_import=True)

        tree = ast.parse(path.read_text(encoding='utf-8'), filename=str(path))
        self.assertEqual(prohibited_imports_present(tree), [])
        self.assertEqual(prohibited_calls_present(tree), [])
        # Planner import is expected; bare nft / nftables packages are not.
        names = imported_module_names(tree)
        self.assertTrue(
            'enforcement' in names or any(n.endswith('.enforcement') for n in names),
            'expected relative enforcement planner import for build_plan/persist_plan',
        )
        self.assertNotIn('nftables', {n.lower() for n in names})
        self.assertNotIn('nft', {n.lower() for n in names})

    def test_frozen_algo_hashes_unchanged(self):
        import hashlib
        expected = {
            'detection.py': '01fa5d2fb926d16445ff970af44bf8ddb84c883e85cd566f8e0a26a25edee720',
            'simulation.py': '41c82572add8d79e3ea2479891b2c190a1a9f375e81c9e90ed151851525b8fc4',
            'trust.py': 'dce7ee464a4725c108578e82ff40e55db109000fc39ef2151e6c5edccb75bbfa',
            'features.py': '4a7a030f7b0d587a41bc5a3df0d3f8355c4364c5df3fa55020418ea59d7f8845',
        }
        for name, exp in expected.items():
            path = PIN / 'trustedge' / name
            h = hashlib.sha256(path.read_bytes()).hexdigest()
            self.assertEqual(h, exp, name)


if __name__ == '__main__':
    unittest.main()
