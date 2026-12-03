"""Non-blocking Phase 1 tee: Phase 2 never waits on Phase 1."""
from __future__ import annotations

import queue
import threading
import time
from dataclasses import dataclass, field
from typing import Callable

from .metadata import PacketMetadata, is_packet_metadata
from .schemas import epoch_event, loss_event, packet_envelope, watermark_event


@dataclass
class TeeCounters:
    phase2_delivered: int = 0
    phase1_considered: int = 0
    phase1_queued: int = 0
    phase1_queue_full: int = 0
    loss_emitted: int = 0
    loss_channel_overflow: int = 0
    watermarks_emitted: int = 0
    export_epoch: int = 0
    last_seq: int = 0


class NonBlockingPhase1Tee:
    """Dual-deliver from a source queue: reliable Phase 2 + best-effort Phase 1.

    Sequence is assigned *before* Phase 1 ``put_nowait``. A full Phase 1 queue
    emits a loss event with the same seq/mac/ts and never blocks Phase 2.
    """

    def __init__(
        self,
        source_queue: queue.Queue,
        phase2_queue: queue.Queue,
        phase1_queue: queue.Queue,
        loss_queue: queue.Queue,
        *,
        phase1_maxsize: int | None = None,
        watermark_every: int = 32,
        on_loss_channel_overflow: Callable[[], None] | None = None,
    ) -> None:
        if phase2_queue.maxsize <= 0:
            raise ValueError('phase2_queue must be bounded')
        if phase1_queue.maxsize <= 0:
            raise ValueError('phase1_queue must be bounded')
        if loss_queue.maxsize <= 0:
            raise ValueError('loss_queue must be bounded')
        self.source_queue = source_queue
        self.phase2_queue = phase2_queue
        self.phase1_queue = phase1_queue
        self.loss_queue = loss_queue
        self.watermark_every = max(1, int(watermark_every))
        self.on_loss_channel_overflow = on_loss_channel_overflow
        self.counters = TeeCounters()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.RLock()
        self._loss_channel_failed = False
        self._started_epoch = False

    @property
    def loss_channel_failed(self) -> bool:
        return self._loss_channel_failed

    def start(self, *, new_epoch: bool = True) -> None:
        if self._thread is not None:
            raise RuntimeError('tee already started')
        if new_epoch:
            with self._lock:
                self.counters.export_epoch += 1
                self.counters.last_seq = 0
            self._emit_control(epoch_event(
                export_epoch=self.counters.export_epoch,
                reason='exporter_restart',
            ))
            self._started_epoch = True
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name='phase1-nonblocking-tee', daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 5.0) -> TeeCounters:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout)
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

    def _run(self) -> None:
        while not self._stop.is_set() or not self.source_queue.empty():
            try:
                packet = self.source_queue.get(timeout=0.05)
            except queue.Empty:
                continue
            if not is_packet_metadata(packet):
                continue
            # Phase 2 first — may block briefly; never gated on Phase 1.
            self.phase2_queue.put(packet)
            with self._lock:
                self.counters.phase2_delivered += 1

            with self._lock:
                self.counters.last_seq += 1
                seq = self.counters.last_seq
                epoch = self.counters.export_epoch
                self.counters.phase1_considered += 1
            # Normalize duck-typed host PacketMetadata into local envelope fields.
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
                    ts=packet.timestamp,
                    source_mac=packet.source_mac,
                    reason='phase1_queue_full',
                ))
            if seq % self.watermark_every == 0:
                self._emit_control(watermark_event(
                    export_epoch=epoch, seq=seq, ts=packet.timestamp,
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
            # Last-resort: try to leave a sentinel (may also fail).
            try:
                self.loss_queue.put_nowait({
                    'v': 1,
                    'type': 'loss',
                    'export_epoch': self.counters.export_epoch,
                    'seq': self.counters.last_seq,
                    'ts': time.time(),
                    'source_mac': '',
                    'reason': 'loss_channel_overflow',
                })
            except queue.Full:
                pass
