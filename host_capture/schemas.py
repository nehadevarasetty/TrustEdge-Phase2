"""IPC / control message schemas for Phase 1 export."""
from __future__ import annotations

from typing import Any

from .metadata import PacketMetadata

PROTOCOL_VERSION = 1

LOSS_REASONS = frozenset({
    'phase1_queue_full',
    'socket_eagain',
    'socket_send_failed',
    'exporter_restart',
    'ipc_disconnect',
    'loss_channel_overflow',
    'export_thread_dead',
    'sequence_gap',
})


def packet_envelope(
    *,
    export_epoch: int,
    seq: int,
    packet: PacketMetadata,
) -> dict[str, Any]:
    return {
        'v': PROTOCOL_VERSION,
        'type': 'packet',
        'export_epoch': int(export_epoch),
        'seq': int(seq),
        'ts': float(packet.timestamp),
        'source_mac': packet.source_mac,
        'source_ip': packet.source_ip,
        'destination_ip': packet.destination_ip,
        'protocol': int(packet.protocol),
        'source_port': packet.source_port,
        'destination_port': packet.destination_port,
        'length': int(packet.length),
        'tcp_syn': bool(packet.tcp_syn),
        'dns_label': packet.dns_label,
        'dns_response': bool(packet.dns_response),
        'dns_nxdomain': bool(packet.dns_nxdomain),
    }


def loss_event(
    *,
    export_epoch: int,
    seq: int,
    ts: float,
    source_mac: str,
    reason: str,
) -> dict[str, Any]:
    if reason not in LOSS_REASONS:
        raise ValueError(f'unknown loss reason: {reason!r}')
    return {
        'v': PROTOCOL_VERSION,
        'type': 'loss',
        'export_epoch': int(export_epoch),
        'seq': int(seq),
        'ts': float(ts),
        'source_mac': source_mac,
        'reason': reason,
    }


def watermark_event(
    *,
    export_epoch: int,
    seq: int,
    ts: float,
) -> dict[str, Any]:
    """All packets considered up to seq have been accounted (delivered or lost)."""
    return {
        'v': PROTOCOL_VERSION,
        'type': 'watermark',
        'export_epoch': int(export_epoch),
        'seq': int(seq),
        'ts': float(ts),
    }


def epoch_event(*, export_epoch: int, reason: str = 'exporter_restart') -> dict[str, Any]:
    return {
        'v': PROTOCOL_VERSION,
        'type': 'epoch',
        'export_epoch': int(export_epoch),
        'reason': reason,
    }
