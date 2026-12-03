"""Export thread: Phase 1 queue → AF_UNIX. Failures never stop Phase 2."""
from __future__ import annotations

import queue
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from .ipc import UnixExporter
from .schemas import loss_event
from .tee import NonBlockingPhase1Tee


@dataclass
class ExporterCounters:
    packets_sent: int = 0
    control_sent: int = 0
    socket_eagain: int = 0
    socket_send_failed: int = 0
    ipc_disconnect: int = 0
    exporter_restarts: int = 0
    thread_deaths: int = 0


class Phase1Exporter:
    """Drains phase1_queue and loss_queue onto packet/control sockets.

    Packet path and control path are independent. A send failure emits a loss
    event on the control channel with the same seq/mac/ts when available.
    """

    def __init__(
        self,
        tee: NonBlockingPhase1Tee,
        packet_exporter: UnixExporter,
        control_exporter: UnixExporter,
        *,
        on_fatal: Callable[[str], None] | None = None,
    ) -> None:
        self.tee = tee
        self.packet_exporter = packet_exporter
        self.control_exporter = control_exporter
        self.on_fatal = on_fatal
        self.counters = ExporterCounters()
        self._stop = threading.Event()
        self._pkt_thread: threading.Thread | None = None
        self._ctl_thread: threading.Thread | None = None
        self._lock = threading.RLock()

    def start(self) -> None:
        if self._pkt_thread is not None:
            raise RuntimeError('exporter already started')
        with self._lock:
            self.counters.exporter_restarts += 1
        self._stop.clear()
        self._pkt_thread = threading.Thread(
            target=self._packet_loop, name='phase1-packet-export', daemon=True)
        self._ctl_thread = threading.Thread(
            target=self._control_loop, name='phase1-control-export', daemon=True)
        self._pkt_thread.start()
        self._ctl_thread.start()

    def stop(self, timeout: float = 5.0) -> ExporterCounters:
        self._stop.set()
        for t in (self._pkt_thread, self._ctl_thread):
            if t is not None:
                t.join(timeout)
        self.packet_exporter.close()
        self.control_exporter.close()
        return self.snapshot()

    def snapshot(self) -> ExporterCounters:
        with self._lock:
            c = self.counters
            return ExporterCounters(
                packets_sent=c.packets_sent,
                control_sent=c.control_sent,
                socket_eagain=c.socket_eagain,
                socket_send_failed=c.socket_send_failed,
                ipc_disconnect=c.ipc_disconnect,
                exporter_restarts=c.exporter_restarts,
                thread_deaths=c.thread_deaths,
            )

    def _record_send_reason(self, reason: str | None) -> None:
        if reason is None:
            return
        with self._lock:
            if reason == 'socket_eagain':
                self.counters.socket_eagain += 1
            elif reason == 'socket_send_failed':
                self.counters.socket_send_failed += 1
            elif reason == 'ipc_disconnect':
                self.counters.ipc_disconnect += 1

    def _packet_loop(self) -> None:
        try:
            while not self._stop.is_set() or not self.tee.phase1_queue.empty():
                try:
                    env = self.tee.phase1_queue.get(timeout=0.05)
                except queue.Empty:
                    continue
                if not isinstance(env, dict):
                    continue
                reason = self.packet_exporter.send_json(
                    env, eagain_retries=40, eagain_sleep_s=0.002)
                if reason is None:
                    with self._lock:
                        self.counters.packets_sent += 1
                    continue
                self._record_send_reason(reason)
                # Mirror loss onto control channel with identical seq identity.
                loss = loss_event(
                    export_epoch=int(env.get('export_epoch', 0)),
                    seq=int(env.get('seq', 0)),
                    ts=float(env.get('ts', time.time())),
                    source_mac=str(env.get('source_mac') or ''),
                    reason=reason,
                )
                try:
                    self.tee.loss_queue.put_nowait(loss)
                except queue.Full:
                    if self.on_fatal:
                        self.on_fatal('loss_channel_overflow')
        except Exception:
            with self._lock:
                self.counters.thread_deaths += 1
            if self.on_fatal:
                self.on_fatal('export_thread_dead')

    def _control_loop(self) -> None:
        try:
            while not self._stop.is_set() or not self.tee.loss_queue.empty():
                try:
                    event = self.tee.loss_queue.get(timeout=0.05)
                except queue.Empty:
                    continue
                if not isinstance(event, dict):
                    continue
                # Control path uses a longer EAGAIN budget (~1s) so brief
                # consumer stalls do not immediately degrade Phase 2 export.
                reason = self.control_exporter.send_json(
                    event, eagain_retries=200, eagain_sleep_s=0.005)
                if reason is None:
                    with self._lock:
                        self.counters.control_sent += 1
                    continue
                self._record_send_reason(reason)
                if self.on_fatal:
                    self.on_fatal(reason or 'socket_send_failed')
        except Exception:
            with self._lock:
                self.counters.thread_deaths += 1
            if self.on_fatal:
                self.on_fatal('export_thread_dead')


def wire_tee_and_exporter(
    source_queue: queue.Queue,
    phase2_queue: queue.Queue,
    *,
    phase1_maxsize: int = 1024,
    loss_maxsize: int = 4096,
    packet_sock: str,
    control_sock: str,
    watermark_every: int = 32,
    on_fatal: Callable[[str], None] | None = None,
) -> tuple[NonBlockingPhase1Tee, Phase1Exporter]:
    """Factory for additive tee + exporter (Phase 2 queue supplied by caller)."""
    phase1_queue: queue.Queue = queue.Queue(maxsize=phase1_maxsize)
    loss_queue: queue.Queue = queue.Queue(maxsize=loss_maxsize)
    overflow_flag = {'hit': False}

    def _on_overflow() -> None:
        overflow_flag['hit'] = True
        if on_fatal:
            on_fatal('loss_channel_overflow')

    tee = NonBlockingPhase1Tee(
        source_queue,
        phase2_queue,
        phase1_queue,
        loss_queue,
        watermark_every=watermark_every,
        on_loss_channel_overflow=_on_overflow,
    )
    exporter = Phase1Exporter(
        tee,
        # Export thread may block on AF_UNIX; Phase 2 path uses tee put_nowait.
        UnixExporter(packet_sock, blocking_sends=True),
        UnixExporter(control_sock, blocking_sends=True),
        on_fatal=on_fatal,
    )
    return tee, exporter
