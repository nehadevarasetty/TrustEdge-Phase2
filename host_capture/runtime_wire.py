"""Additive Phase 1 export wiring for the host Phase 2 ``build_pi_runtime`` pattern.

When ``TRUSTEDGE_PHASE1_EXPORT`` is enabled, capture writes through a
``Phase2PrimaryExportQueue`` that:

1. ``put_nowait`` to the Phase 2 engine queue (original Full → drop semantics)
2. Only on success, assigns seq and best-effort Phase 1 enqueue

Default: export disabled → identical single-queue Phase 2 topology.
"""
from __future__ import annotations

import queue
import os
from dataclasses import dataclass
from typing import Any, Callable

from .config import (
    phase1_export_enabled,
    phase1_loss_queue_maxsize,
    phase1_queue_maxsize,
)
from .exporter import Phase1Exporter
from .ipc import UnixExporter, select_production_socket_type
from .phase2_primary import Phase2PrimaryBridge, build_phase2_primary_bridge


DEFAULT_PACKET_SOCK = '/run/trustedge/phase1-packets.sock'
DEFAULT_CONTROL_SOCK = '/run/trustedge/phase1-control.sock'
DEFAULT_SOURCE_QUEUE_SIZE = 65536


@dataclass
class Phase1ExportHandle:
    """Live export control. ``None`` fields when export is disabled."""

    enabled: bool
    bridge: Phase2PrimaryBridge | None = None
    exporter: Phase1Exporter | None = None
    source_queue: queue.Queue | None = None
    phase2_queue: queue.Queue | None = None

    # Back-compat alias used by older tests / docs
    @property
    def tee(self) -> Phase2PrimaryBridge | None:
        return self.bridge

    def start(self) -> None:
        if not self.enabled:
            return
        assert self.bridge is not None and self.exporter is not None
        self.bridge.start(new_epoch=True)
        self.exporter.start()

    def stop(self) -> dict[str, Any]:
        out: dict[str, Any] = {'enabled': self.enabled}
        if self.exporter is not None:
            out['exporter'] = self.exporter.stop().__dict__
        if self.bridge is not None:
            out['tee'] = self.bridge.stop().__dict__
            out['bridge'] = out['tee']
        return out


def wire_capture_queues(
    *,
    environ: dict[str, str] | None = None,
    source_maxsize: int = DEFAULT_SOURCE_QUEUE_SIZE,
    phase2_maxsize: int | None = None,
    packet_sock: str | None = None,
    control_sock: str | None = None,
    watermark_every: int = 32,
    on_fatal: Callable[[str], None] | None = None,
    auto_start: bool = False,
) -> tuple[Any, queue.Queue, Phase1ExportHandle]:
    """Return (capture_output_queue, phase2_input_queue, handle).

    When export is disabled, both queues are the **same** object and handle.enabled
    is False — Phase 2 topology is unchanged.

    When enabled, capture_output_queue is a ``Phase2PrimaryExportQueue`` whose
    ``put_nowait`` preserves Phase 2 Full semantics; phase2_input_queue is the
    inner queue consumed by ``SlidingFeatureEngine``.
    """
    env = os.environ if environ is None else environ
    p2_size = phase2_maxsize if phase2_maxsize is not None else source_maxsize

    if not phase1_export_enabled(env):
        q: queue.Queue = queue.Queue(maxsize=p2_size)
        return q, q, Phase1ExportHandle(enabled=False, source_queue=q, phase2_queue=q)

    def _fatal(reason: str) -> None:
        if on_fatal:
            on_fatal(reason)

    bridge = build_phase2_primary_bridge(
        phase2_maxsize=p2_size,
        phase1_maxsize=phase1_queue_maxsize(env),
        loss_maxsize=phase1_loss_queue_maxsize(env),
        watermark_every=watermark_every,
        on_loss_channel_overflow=lambda: _fatal('loss_channel_overflow'),
    )
    sock_type = select_production_socket_type()
    pkt = packet_sock or env.get('TRUSTEDGE_PHASE1_PACKET_SOCK', DEFAULT_PACKET_SOCK)
    ctl = control_sock or env.get('TRUSTEDGE_PHASE1_CONTROL_SOCK', DEFAULT_CONTROL_SOCK)
    # Phase1Exporter expects .phase1_queue / .loss_queue on tee-like object.
    exporter = Phase1Exporter(
        bridge,  # type: ignore[arg-type]
        UnixExporter(pkt, sock_type=sock_type),
        UnixExporter(ctl, sock_type=sock_type),
        on_fatal=_fatal,
    )
    handle = Phase1ExportHandle(
        enabled=True,
        bridge=bridge,
        exporter=exporter,
        source_queue=bridge.capture_queue,  # type: ignore[arg-type]
        phase2_queue=bridge.phase2_queue,
    )
    if auto_start:
        handle.start()
    return bridge.capture_queue, bridge.phase2_queue, handle
