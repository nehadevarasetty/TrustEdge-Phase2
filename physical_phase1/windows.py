"""Per-MAC 60s non-overlapping window lifecycle with watermark completeness."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .adapter import AdaptedPacket


WINDOW_SECONDS = 60.0
MIN_PACKETS = 5
STALE_SECONDS = 180.0

# Incomplete is terminal for admission.
INCOMPLETE_REASONS = frozenset({
    'phase1_queue_overflow',
    'phase1_queue_full',
    'socket_send_failed',
    'socket_eagain',
    'ipc_disconnect',
    'exporter_restart',
    'sequence_gap',
    'loss_channel_overflow',
    'insufficient_packets',
    'invalid_packet',
    'release_pin_mismatch',
    'export_thread_dead',
    'epoch_change',
    'watermark_incomplete',
})


@dataclass
class Window:
    mac: str
    start: float
    end: float
    export_epoch: int
    packets: list[AdaptedPacket] = field(default_factory=list)
    state: str = 'OPEN'  # OPEN | COMPLETE | INCOMPLETE
    reason: str | None = None
    seq_seen: set[int] = field(default_factory=set)
    loss_seqs: set[int] = field(default_factory=set)
    min_seq: int | None = None
    max_seq: int | None = None
    watermark_seq: int | None = None  # highest watermark covering this window

    def mark_incomplete(self, reason: str) -> None:
        if self.state != 'OPEN':
            return
        self.state = 'INCOMPLETE'
        self.reason = reason

    def add_packet(self, pkt: AdaptedPacket, seq: int) -> None:
        if self.state != 'OPEN':
            return
        self.packets.append(pkt)
        self.seq_seen.add(seq)
        self.min_seq = seq if self.min_seq is None else min(self.min_seq, seq)
        self.max_seq = seq if self.max_seq is None else max(self.max_seq, seq)

    def add_loss(self, seq: int, reason: str) -> None:
        if self.state != 'OPEN':
            return
        self.loss_seqs.add(seq)
        # Queue overflow / IPC failures invalidate the open window.
        mapped = {
            'phase1_queue_full': 'phase1_queue_overflow',
            'socket_eagain': 'socket_send_failed',
            'socket_send_failed': 'socket_send_failed',
            'exporter_restart': 'exporter_restart',
            'ipc_disconnect': 'ipc_disconnect',
            'loss_channel_overflow': 'loss_channel_overflow',
            'export_thread_dead': 'export_thread_dead',
            'sequence_gap': 'sequence_gap',
        }.get(reason, reason)
        self.mark_incomplete(mapped)

    def note_watermark(self, seq: int) -> None:
        if self.watermark_seq is None or seq > self.watermark_seq:
            self.watermark_seq = seq

    def try_complete(self, *, now: float, global_watermark: int | None) -> bool:
        """Attempt COMPLETE. Returns True if state changed to COMPLETE/INCOMPLETE."""
        if self.state != 'OPEN':
            return False
        if now < self.end:
            return False
        # Watermark must prove all packets considered before boundary accounted.
        if global_watermark is None:
            return False
        if self.max_seq is not None and global_watermark < self.max_seq:
            return False
        # Also require watermark to cover the interval boundary consideration.
        # If we never saw any seq, still need a watermark >= 0 for the epoch.
        if self.max_seq is None and global_watermark < 0:
            return False

        # Do NOT require contiguous global seq numbers inside a per-MAC window.
        # Export sequence numbers are global across all devices; interleaved
        # MACs would otherwise always look like a gap. Global gaps (missing
        # seq without a loss record) are enforced in
        # PhysicalEvaluator._on_watermark via _accounted_seqs / _invalidate_all.
        # Per-window loss_seqs still invalidate via add_loss().

        if len(self.packets) < MIN_PACKETS:
            self.mark_incomplete('insufficient_packets')
            return True

        self.state = 'COMPLETE'
        self.reason = 'complete'
        return True


@dataclass
class DeviceWindows:
    mac: str
    open_window: Window | None = None
    completed: list[Window] = field(default_factory=list)
    # Windows closed inside ensure_open (boundary/epoch) awaiting evaluator persist/admit.
    pending_closed: list[Window] = field(default_factory=list)
    # Past-due OPEN windows waiting for watermark before COMPLETE/INCOMPLETE.
    awaiting_watermark: list[Window] = field(default_factory=list)
    incomplete_count: int = 0
    last_seen: float = 0.0
    last_ip: str | None = None
    last_reason: str | None = None
    # Terminal intervals cannot be revived by late packets.
    closed_keys: set[tuple[float, int]] = field(default_factory=set)

    def ensure_open(self, ts: float, export_epoch: int) -> Window | None:
        boundary = (int(ts // WINDOW_SECONDS)) * WINDOW_SECONDS
        key = (boundary, export_epoch)
        if key in self.closed_keys:
            return None  # terminal — ignore late arrivals
        if self.open_window is not None:
            w = self.open_window
            if w.export_epoch != export_epoch:
                w.mark_incomplete('epoch_change')
                self._close_open()
            elif abs(w.start - boundary) > 1e-9:
                # Non-overlapping: park prior OPEN for watermark completion instead
                # of force-incomplete (control-socket watermarks often lag slightly).
                if w.state == 'OPEN':
                    self.awaiting_watermark.append(w)
                    self.open_window = None
                else:
                    self._close_open()
        if self.open_window is None:
            if key in self.closed_keys:
                return None
            self.open_window = Window(
                mac=self.mac,
                start=boundary,
                end=boundary + WINDOW_SECONDS,
                export_epoch=export_epoch,
            )
        return self.open_window

    def _close_open(self) -> None:
        w = self.open_window
        if w is None:
            return
        self.closed_keys.add((w.start, w.export_epoch))
        if w.state == 'INCOMPLETE':
            self.incomplete_count += 1
            self.last_reason = w.reason
        elif w.state == 'COMPLETE':
            self.last_reason = w.reason
        self.completed.append(w)
        self.pending_closed.append(w)
        self.open_window = None

    def invalidate_open(self, reason: str) -> None:
        if self.open_window and self.open_window.state == 'OPEN':
            self.open_window.mark_incomplete(reason)

    def is_stale(self, now: float) -> bool:
        if self.last_seen <= 0:
            return True
        return (now - self.last_seen) > STALE_SECONDS
