"""Infrastructure / gateway role helpers for the physical Phase 1 plane.

Endpoint learning and trust evaluation apply only to real endpoints.
The Raspberry Pi gateway (eth1 MAC / raspberry-pi-gateway role) is the
observation + enforcement plane — not a learner.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

INFRASTRUCTURE_ROLES = frozenset({
    'raspberry-pi-gateway',
    'iot-gateway',
    'gateway',
})

# Never subject to physical MAC quarantine (management / essential infra).
PROTECTED_ROLES = frozenset({
    'raspberry-pi-gateway',
    'iot-gateway',
    'gateway',
    'wifi-router',
    'wi-fi-router',
    'router',
})

_DEFAULT_DEVICES = '/etc/trustedge/devices.json'


def normalize_mac(value: Any) -> str | None:
    if not value:
        return None
    text = str(value).strip().lower().replace('-', ':')
    parts = text.split(':')
    if len(parts) != 6:
        return None
    try:
        return ':'.join(f'{int(p, 16):02x}' for p in parts)
    except ValueError:
        return None


def load_registry(path: str | Path | None = None) -> dict[str, dict]:
    """Return mac → registry record. Empty dict on missing/invalid file."""
    raw_path = path or os.environ.get('TRUSTEDGE_PHYSICAL_DEVICES_PATH') or _DEFAULT_DEVICES
    p = Path(raw_path)
    try:
        doc = json.loads(p.read_text(encoding='utf-8'))
    except (OSError, json.JSONDecodeError, TypeError):
        return {}
    devices = doc.get('devices') if isinstance(doc, dict) else None
    out: dict[str, dict] = {}
    if isinstance(devices, dict):
        items = devices.values()
    elif isinstance(devices, list):
        items = devices
    else:
        return out
    for item in items:
        if not isinstance(item, dict):
            continue
        mac = normalize_mac(item.get('mac'))
        if not mac:
            continue
        out[mac] = dict(item)
        out[mac]['mac'] = mac
    return out


def role_key(record: dict | None) -> str:
    if not record:
        return ''
    raw = (record.get('device_type') or record.get('role') or '').strip()
    return raw.lower().replace(' ', '-')


def is_infrastructure_role(role: str | None) -> bool:
    key = (role or '').strip().lower().replace(' ', '-')
    if key in INFRASTRUCTURE_ROLES:
        return True
    return 'gateway' in key and 'wifi' not in key


def is_protected_role(role: str | None) -> bool:
    key = (role or '').strip().lower().replace(' ', '-')
    if key in PROTECTED_ROLES or is_infrastructure_role(key):
        return True
    return 'router' in key or 'gateway' in key


def infrastructure_macs(
    registry: dict[str, dict] | None = None,
    *,
    extra: str | None = None,
) -> set[str]:
    """MACs exempt from endpoint baseline learning / trust evaluation."""
    reg = registry if registry is not None else load_registry()
    macs: set[str] = set()
    for mac, rec in reg.items():
        if is_infrastructure_role(role_key(rec)):
            macs.add(mac)
    env = (extra if extra is not None else os.environ.get(
        'TRUSTEDGE_PHYSICAL_INFRASTRUCTURE_MACS', '')).strip()
    for part in env.replace(';', ',').split(','):
        m = normalize_mac(part)
        if m:
            macs.add(m)
    return macs


def protected_macs(registry: dict[str, dict] | None = None) -> set[str]:
    """MACs that must never appear in physical quarantine enforcement sets."""
    reg = registry if registry is not None else load_registry()
    macs = set(infrastructure_macs(reg))
    for mac, rec in reg.items():
        if is_protected_role(role_key(rec)):
            macs.add(mac)
    return macs
