"""Host PacketMetadata / envelope → frozen Phase 1 Packet adapter.

Physical-only compatibility contract. MAC-primary identity. syn_only flag fidelity.
packet_size_semantics = ipv4_total_length (no artificial Ethernet framing).
"""
from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any


PROTOCOL_MAP = {
    1: 'icmp',
    6: 'tcp',
    17: 'udp',
}

FLAG_FIDELITY = 'syn_only'
PACKET_SIZE_SEMANTICS = 'ipv4_total_length'


class AdapterError(ValueError):
    """Invalid or unsupported host packet metadata."""


@dataclass(frozen=True)
class AdaptedPacket:
    """Phase 1 Packet fields plus physical attribution metadata."""

    src: str
    dst: str
    size: int
    protocol: str
    port: int
    syn: bool
    timestamp: float
    sport: int
    tcp_flags: str
    source_mac: str
    flag_fidelity: str = FLAG_FIDELITY
    packet_size_semantics: str = PACKET_SIZE_SEMANTICS
    warnings: tuple[str, ...] = ()

    def as_phase1_kwargs(self) -> dict[str, Any]:
        return {
            'src': self.src,
            'dst': self.dst,
            'size': self.size,
            'protocol': self.protocol,
            'port': self.port,
            'syn': self.syn,
            'timestamp': self.timestamp,
            'sport': self.sport,
            'tcp_flags': self.tcp_flags,
        }


def _require_str(value: Any, field: str) -> str:
    if value is None:
        raise AdapterError(f'missing {field}')
    text = str(value).strip()
    if not text:
        raise AdapterError(f'empty {field}')
    return text


def _normalize_mac(value: Any) -> str:
    text = _require_str(value, 'source_mac').lower().replace('-', ':')
    parts = text.split(':')
    if len(parts) != 6:
        raise AdapterError(f'malformed source_mac: {value!r}')
    try:
        return ':'.join(f'{int(p, 16):02x}' for p in parts)
    except ValueError as exc:
        raise AdapterError(f'malformed source_mac: {value!r}') from exc


def _port(value: Any) -> int:
    if value is None:
        return 0
    try:
        p = int(value)
    except (TypeError, ValueError) as exc:
        raise AdapterError(f'invalid port: {value!r}') from exc
    if p < 0 or p > 65535:
        raise AdapterError(f'port out of range: {p}')
    return p


def adapt_envelope(envelope: dict[str, Any]) -> AdaptedPacket:
    """Convert a Phase 1 export packet envelope to adapted Phase 1 fields."""
    if not isinstance(envelope, dict):
        raise AdapterError('envelope must be a dict')
    if envelope.get('type') not in (None, 'packet'):
        raise AdapterError(f'not a packet envelope: type={envelope.get("type")!r}')

    ts = envelope.get('ts', envelope.get('timestamp'))
    try:
        timestamp = float(ts)
    except (TypeError, ValueError) as exc:
        raise AdapterError(f'invalid timestamp: {ts!r}') from exc
    if not math.isfinite(timestamp) or timestamp < 0:
        raise AdapterError(f'invalid timestamp: {timestamp!r}')

    try:
        length = int(envelope.get('length'))
    except (TypeError, ValueError) as exc:
        raise AdapterError(f'invalid length: {envelope.get("length")!r}') from exc
    if length < 0:
        raise AdapterError(f'negative packet length: {length}')

    try:
        proto_num = int(envelope.get('protocol'))
    except (TypeError, ValueError) as exc:
        raise AdapterError(f'invalid protocol: {envelope.get("protocol")!r}') from exc

    protocol = PROTOCOL_MAP.get(proto_num, 'other')
    tcp_syn = bool(envelope.get('tcp_syn'))
    warnings: list[str] = []

    # syn_only: host SYN AND NOT ACK semantics — never invent full TCP flags.
    if protocol == 'tcp':
        tcp_flags = 'S' if tcp_syn else ''
        if tcp_syn:
            warnings.append(
                'flag_fidelity=syn_only: host tcp_syn is SYN-without-ACK; '
                "Scapy 'S' in str(flags) would also count SYN+ACK")
    else:
        tcp_flags = ''
        if tcp_syn:
            warnings.append('tcp_syn set on non-TCP protocol; ignored for flags')

    return AdaptedPacket(
        src=_require_str(envelope.get('source_ip') or envelope.get('src'), 'source_ip'),
        dst=_require_str(envelope.get('destination_ip') or envelope.get('dst'), 'destination_ip'),
        size=length,
        protocol=protocol,
        port=_port(envelope.get('destination_port', envelope.get('port'))),
        syn=tcp_syn if protocol == 'tcp' else False,
        timestamp=timestamp,
        sport=_port(envelope.get('source_port', envelope.get('sport'))),
        tcp_flags=tcp_flags,
        source_mac=_normalize_mac(envelope.get('source_mac')),
        warnings=tuple(warnings),
    )


def demonstrate_syn_ack_mismatch() -> dict[str, Any]:
    """Document Scapy `'S' in str(flags)` vs host SYN-AND-NOT-ACK.

    Scapy-style flag string for SYN+ACK is typically ``'SA'``; ``'S' in 'SA'``
    is True. Host ``tcp_syn`` for SYN+ACK is False under SYN AND NOT ACK.
    """
    scapy_style_flags = 'SA'  # SYN+ACK
    scapy_counts_syn = 'S' in scapy_style_flags
    host_tcp_syn = False  # SYN AND NOT ACK → False for SYN+ACK
    adapted = adapt_envelope({
        'type': 'packet',
        'ts': 1.0,
        'source_mac': 'aa:bb:cc:dd:ee:ff',
        'source_ip': '192.168.10.10',
        'destination_ip': '192.168.10.1',
        'protocol': 6,
        'source_port': 12345,
        'destination_port': 443,
        'length': 60,
        'tcp_syn': host_tcp_syn,
    })
    return {
        'scapy_flags': scapy_style_flags,
        'scapy_S_in_flags': scapy_counts_syn,
        'host_tcp_syn_syn_and_not_ack': host_tcp_syn,
        'adapted_syn': adapted.syn,
        'adapted_tcp_flags': adapted.tcp_flags,
        'mismatch': scapy_counts_syn and not adapted.syn,
        'flag_fidelity': FLAG_FIDELITY,
    }
