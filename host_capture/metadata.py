"""Host PacketMetadata contract (matches Pi capture.collector)."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class PacketMetadata:
    timestamp: float
    source_mac: str
    source_ip: str
    destination_ip: str
    protocol: int
    source_port: int | None
    destination_port: int | None
    length: int
    tcp_syn: bool
    dns_label: str | None = None
    dns_response: bool = False
    dns_nxdomain: bool = False


_REQUIRED_ATTRS = (
    'timestamp', 'source_mac', 'source_ip', 'destination_ip',
    'protocol', 'source_port', 'destination_port', 'length', 'tcp_syn',
)


def is_packet_metadata(obj: Any) -> bool:
    """True for local PacketMetadata or duck-typed host capture.collector objects."""
    if isinstance(obj, PacketMetadata):
        return True
    return all(hasattr(obj, name) for name in _REQUIRED_ATTRS)
