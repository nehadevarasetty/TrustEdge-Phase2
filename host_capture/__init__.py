"""Additive host AF_PACKET tee/export for Phase 1 physical evaluator.

This package mirrors the approved Stage 5 D1/D2 contract for the Pi host runtime
(`runtime/pi_service.py` + capture). It is developed and tested locally; Pi
deployment is out of scope for Stage 5.

Phase 2 delivery must never block on Phase 1.
"""

from .metadata import PacketMetadata, is_packet_metadata
from .tee import NonBlockingPhase1Tee, TeeCounters
from .schemas import packet_envelope, loss_event, watermark_event, epoch_event
from .exporter import Phase1Exporter, wire_tee_and_exporter
from .ipc import UnixExporter, select_production_socket_type, select_socket_type
from .config import phase1_export_enabled
from .runtime_wire import wire_capture_queues, Phase1ExportHandle
from .phase2_primary import Phase2PrimaryExportQueue, Phase2PrimaryBridge, build_phase2_primary_bridge

__all__ = [
    'PacketMetadata',
    'is_packet_metadata',
    'NonBlockingPhase1Tee',
    'TeeCounters',
    'Phase1Exporter',
    'wire_tee_and_exporter',
    'wire_capture_queues',
    'Phase1ExportHandle',
    'phase1_export_enabled',
    'Phase2PrimaryExportQueue',
    'Phase2PrimaryBridge',
    'build_phase2_primary_bridge',
    'UnixExporter',
    'select_production_socket_type',
    'select_socket_type',
    'packet_envelope',
    'loss_event',
    'watermark_event',
    'epoch_event',
]

DEFAULT_PHASE1_QUEUE_MAXSIZE = 1024
DEFAULT_LOSS_QUEUE_MAXSIZE = 4096
