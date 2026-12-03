"""D1 gate: non-blocking Phase 1 tee preserves Phase 2 under overflow/failure."""
from __future__ import annotations

import queue
import threading
import time
import unittest

from host_capture.metadata import PacketMetadata
from host_capture.tee import NonBlockingPhase1Tee


def _pkt(mac='aa:bb:cc:dd:ee:01', ts=1.0, syn=False):
    return PacketMetadata(
        timestamp=ts,
        source_mac=mac,
        source_ip='192.168.10.10',
        destination_ip='192.168.10.1',
        protocol=6,
        source_port=12345,
        destination_port=443,
        length=60,
        tcp_syn=syn,
    )


class TeeD1Tests(unittest.TestCase):
    def _queues(self, p1=4, loss=64, p2=64):
        return (
            queue.Queue(),
            queue.Queue(maxsize=p2),
            queue.Queue(maxsize=p1),
            queue.Queue(maxsize=loss),
        )

    def test_sequence_assigned_before_enqueue_and_preserved(self):
        src, p2, p1, loss = self._queues()
        tee = NonBlockingPhase1Tee(src, p2, p1, loss, watermark_every=100)
        tee.start()
        src.put(_pkt(ts=1.0))
        src.put(_pkt(ts=2.0))
        time.sleep(0.2)
        tee.stop()
        e1 = p1.get_nowait()
        e2 = p1.get_nowait()
        self.assertEqual(e1['seq'], 1)
        self.assertEqual(e2['seq'], 2)
        self.assertEqual(e1['export_epoch'], 1)
        self.assertEqual(p2.qsize(), 2)

    def test_phase1_full_emits_loss_same_seq_phase2_still_gets_packet(self):
        src, p2, p1, loss = self._queues(p1=1)
        tee = NonBlockingPhase1Tee(src, p2, p1, loss, watermark_every=1000)
        tee.start()
        src.put(_pkt(ts=1.0))
        time.sleep(0.05)
        # Fill phase1; next must drop with loss.
        src.put(_pkt(ts=2.0))
        src.put(_pkt(ts=3.0))
        time.sleep(0.25)
        c = tee.stop()
        self.assertGreaterEqual(c.phase2_delivered, 3)
        self.assertEqual(p2.qsize(), 3)
        self.assertGreaterEqual(c.phase1_queue_full, 1)
        losses = []
        while not loss.empty():
            ev = loss.get_nowait()
            if ev.get('type') == 'loss':
                losses.append(ev)
        self.assertTrue(any(l['reason'] == 'phase1_queue_full' for l in losses))
        # Loss seq matches a considered packet identity.
        for l in losses:
            if l['reason'] == 'phase1_queue_full':
                self.assertEqual(l['source_mac'], 'aa:bb:cc:dd:ee:01')
                self.assertIn(l['seq'], (2, 3))
                break

    def test_loss_channel_overflow_sets_failed_flag(self):
        src, p2, p1, loss = self._queues(p1=1, loss=1)
        hit = {'n': 0}

        def on_ov():
            hit['n'] += 1

        tee = NonBlockingPhase1Tee(
            src, p2, p1, loss, watermark_every=1, on_loss_channel_overflow=on_ov)
        tee.start()
        for i in range(20):
            src.put(_pkt(ts=float(i)))
        time.sleep(0.4)
        c = tee.stop()
        self.assertTrue(tee.loss_channel_failed)
        self.assertGreaterEqual(c.loss_channel_overflow, 1)
        self.assertEqual(p2.qsize(), 20)  # Phase 2 unaffected
        self.assertGreaterEqual(hit['n'], 1)

    def test_epoch_increments_on_start(self):
        src, p2, p1, loss = self._queues()
        tee = NonBlockingPhase1Tee(src, p2, p1, loss)
        tee.start()
        self.assertEqual(tee.snapshot().export_epoch, 1)
        tee.stop()

    def test_exporter_thread_crash_simulation_phase2_continues(self):
        """Phase 2 path is independent of Phase 1 drain thread."""
        src, p2, p1, loss = self._queues(p1=8)
        tee = NonBlockingPhase1Tee(src, p2, p1, loss, watermark_every=1000)
        tee.start()
        # Simulate export not draining — fill p1, continue feeding.
        for i in range(30):
            src.put(_pkt(ts=float(i)))
        time.sleep(0.3)
        c = tee.stop()
        self.assertEqual(c.phase2_delivered, 30)
        self.assertEqual(p2.qsize(), 30)
        self.assertGreater(c.phase1_queue_full, 0)


if __name__ == '__main__':
    unittest.main()
