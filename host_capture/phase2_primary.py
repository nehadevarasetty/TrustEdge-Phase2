"""Phase 2 primary delivery: put_nowait first, then best-effort Phase 1.

Preserves host capture semantics (``queue.Full`` → drop). Phase 1 never runs
unless Phase 2 accepted the packet. Phase 1 never blocks or raises into capture.
"""
from __future__ import annotations

import queue
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable

from .metadata import PacketMetadata, is_packet_metadata
from .schemas import epoch_event, loss_event, packet_envelope, watermark_event
from .tee import TeeCounters


class Phase2PrimaryExportQueue:
    """Drop-in capture output queue: Phase 2 ``put_nowait``, then Phase 1 submit."""

    def __init__(
        self,
        phase2_queue: queue.Queue,
        on_phase2_accepted: Callable[[Any], None],
    ) -> None:
        if phase2_queue.maxsize <= 0:
            raise ValueError('phase2_queue must be bounded')
        self._phase2 = phase2_queue
        self._on_accepted = on_phase2_accepted
        self.maxsize = phase2_queue.maxsize

    @property
    def phase2_queue(self) -> queue.Queue:
        return self._phase2

    def put_nowait(self, item: Any) -> None:
        # Exact Phase 2 contract: Full propagates to capture → dropped_packets++.
        self._phase2.put_nowait(item)
        try:
            self._on_accepted(item)
        except Exception:
            # Phase 1 must never affect Phase 2 after successful delivery.
            pass

    def put(self, item: Any, block: bool = True, timeout: float | None = None) -> None:
        # Capture uses put_nowait only; provide put for queue API completeness.
        if not block:
            return self.put_nowait(item)
        self._phase2.put(item, block=True, timeout=timeout)
        try:
            self._on_accepted(item)
        except Exception:
            pass

    def qsize(self) -> int:
        return self._phase2.qsize()

    def empty(self) -> bool:
        return self._phase2.empty()

    def full(self) -> bool:
        return self._phase2.full()

    def get(self, block: bool = True, timeout: float | None = None):
        raise RuntimeError('Phase2PrimaryExportQueue is capture-output only; use phase2_queue')

    def get_nowait(self):
        raise RuntimeError('Phase2PrimaryExportQueue is capture-output only; use phase2_queue')


@dataclass
class Phase2PrimaryBridge:
    """Owns Phase 1 seq/epoch/loss after successful Phase 2 put_nowait."""

    phase2_queue: queue.Queue
    phase1_queue: queue.Queue
    loss_queue: queue.Queue
    capture_queue: Phase2PrimaryExportQueue
    watermark_every: int = 32
    on_loss_channel_overflow: Callable[[], None] | None = None
    counters: TeeCounters | None = None
    _lock: threading.RLock | None = None
    _loss_channel_failed: bool = False

    def __post_init__(self) -> None:
        if self.counters is None:
            self.counters = TeeCounters()
        if self._lock is None:
            object.__setattr__(self, '_lock', threading.RLock())

    @property
    def loss_channel_failed(self) -> bool:
        return self._loss_channel_failed

    def start(self, *, new_epoch: bool = True) -> None:
        if new_epoch:
            with self._lock:
                self.counters.export_epoch += 1
                self.counters.last_seq = 0
            self._emit_control(epoch_event(
                export_epoch=self.counters.export_epoch,
                reason='exporter_restart',
            ))

    def stop(self, timeout: float = 5.0) -> TeeCounters:
        del timeout
        return self.snapshot()

    def snapshot(self) -> TeeCounters:
        with self._lock:
            c = self.counters
            return TeeCounters(
                phase2_delivered=c.phase2_delivered,
                phase1_considered=c.phase1_considered,
                phase1_queued=c.phase1_queued,
                phase1_queue_full=c.phase1_queue_full,
                loss_emitted=c.loss_emitted,
                loss_channel_overflow=c.loss_channel_overflow,
                watermarks_emitted=c.watermarks_emitted,
                export_epoch=c.export_epoch,
                last_seq=c.last_seq,
            )

    def on_phase2_accepted(self, packet: Any) -> None:
        if not is_packet_metadata(packet):
            return
        with self._lock:
            self.counters.phase2_delivered += 1
            self.counters.last_seq += 1
            seq = self.counters.last_seq
            epoch = self.counters.export_epoch
            self.counters.phase1_considered += 1
        if isinstance(packet, PacketMetadata):
            meta = packet
        else:
            meta = PacketMetadata(
                timestamp=float(packet.timestamp),
                source_mac=str(packet.source_mac),
                source_ip=str(packet.source_ip),
                destination_ip=str(packet.destination_ip),
                protocol=int(packet.protocol),
                source_port=packet.source_port,
                destination_port=packet.destination_port,
                length=int(packet.length),
                tcp_syn=bool(packet.tcp_syn),
                dns_label=getattr(packet, 'dns_label', None),
                dns_response=bool(getattr(packet, 'dns_response', False)),
                dns_nxdomain=bool(getattr(packet, 'dns_nxdomain', False)),
            )
        env = packet_envelope(export_epoch=epoch, seq=seq, packet=meta)
        try:
            self.phase1_queue.put_nowait(env)
            with self._lock:
                self.counters.phase1_queued += 1
        except queue.Full:
            with self._lock:
                self.counters.phase1_queue_full += 1
            self._emit_loss(loss_event(
                export_epoch=epoch,
                seq=seq,
                ts=meta.timestamp,
                source_mac=meta.source_mac,
                reason='phase1_queue_full',
            ))
        if seq % self.watermark_every == 0:
            self._emit_control(watermark_event(
                export_epoch=epoch, seq=seq, ts=meta.timestamp,
            ))
            with self._lock:
                self.counters.watermarks_emitted += 1

    def _emit_loss(self, event: dict) -> None:
        self._emit_control(event)
        with self._lock:
            self.counters.loss_emitted += 1

    def _emit_control(self, event: dict) -> None:
        try:
            self.loss_queue.put_nowait(event)
        except queue.Full:
            with self._lock:
                self.counters.loss_channel_overflow += 1
                self._loss_channel_failed = True
            if self.on_loss_channel_overflow is not None:
                try:
                    self.on_loss_channel_overflow()
                except Exception:
                    pass
            try:
                self.loss_queue.put_nowait({
                    'v': 1, 'type': 'loss',
                    'export_epoch': self.counters.export_epoch,
                    'seq': self.counters.last_seq,
                    'ts': time.time(), 'source_mac': '',
                    'reason': 'loss_channel_overflow',
                })
            except queue.Full:
                pass


def build_phase2_primary_bridge(
    *,
    phase2_maxsize: int,
    phase1_maxsize: int,
    loss_maxsize: int,
    watermark_every: int = 32,
    on_loss_channel_overflow: Callable[[], None] | None = None,
) -> Phase2PrimaryBridge:
    phase2: queue.Queue = queue.Queue(maxsize=phase2_maxsize)
    phase1: queue.Queue = queue.Queue(maxsize=phase1_maxsize)
    loss: queue.Queue = queue.Queue(maxsize=loss_maxsize)
    bridge = Phase2PrimaryBridge(
        phase2_queue=phase2,
        phase1_queue=phase1,
        loss_queue=loss,
        capture_queue=None,  # type: ignore[arg-type]
        watermark_every=watermark_every,
        on_loss_channel_overflow=on_loss_channel_overflow,
    )
    capture = Phase2PrimaryExportQueue(phase2, bridge.on_phase2_accepted)
    bridge.capture_queue = capture
    return bridge
