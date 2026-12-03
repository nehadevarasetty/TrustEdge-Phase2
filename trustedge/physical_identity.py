"""Physical device identity helpers (registry → dashboard type/classification).

Does not invent devices or addresses — only maps an existing registry record.
"""
from __future__ import annotations

# Stable icon keys used by phase1.html CARD_ICONS (with aliases).
_ICON_GATEWAY = 'iot-gateway'
_ICON_ROUTER = 'wifi-router'
_ICON_LAPTOP = 'laptop'
_ICON_CUSTOM = 'custom'

# Explicit classification labels required by Physical Observation inventory.
_ROLE_TO_CLASSIFICATION = {
    'raspberry-pi-gateway': 'Raspberry Pi IoT Gateway',
    'iot-gateway': 'Raspberry Pi IoT Gateway',
    'gateway': 'Raspberry Pi IoT Gateway',
    'wifi-router': 'Wi-Fi Router',
    'wi-fi-router': 'Wi-Fi Router',
    'router': 'Wi-Fi Router',
    'windows-endpoint': 'Windows Endpoint',
    'windows-laptop': 'Windows Endpoint',
    'test-client': 'Windows Endpoint',
    'laptop': 'Windows Endpoint',
}

_ROLE_TO_ICON = {
    'raspberry-pi-gateway': _ICON_GATEWAY,
    'iot-gateway': _ICON_GATEWAY,
    'gateway': _ICON_GATEWAY,
    'wifi-router': _ICON_ROUTER,
    'wi-fi-router': _ICON_ROUTER,
    'router': _ICON_ROUTER,
    'windows-endpoint': _ICON_LAPTOP,
    'windows-laptop': _ICON_LAPTOP,
    'test-client': _ICON_LAPTOP,
    'laptop': _ICON_LAPTOP,
}


def physical_identity_from_registry(reg: dict | None) -> dict:
    """Return name, type (icon key), classification, and role from a registry row.

    Prefer explicit ``classification`` / ``device_type`` / ``role`` fields.
    Never infer ``laptop`` solely because the display name contains that word
    (that misclassified the prior eth1 / Wi-Fi router host).
    """
    reg = reg or {}
    name = (reg.get('name') or '').strip()
    role = (reg.get('role') or '').strip()
    device_type = (reg.get('device_type') or '').strip()
    classification = (reg.get('classification') or '').strip()

    key = (device_type or role).strip().lower().replace(' ', '-')
    if not classification:
        classification = _ROLE_TO_CLASSIFICATION.get(key, '')
    if not classification and key:
        if 'gateway' in key or 'raspberry' in key:
            classification = 'Raspberry Pi IoT Gateway'
        elif 'router' in key or 'wifi' in key or 'wi-fi' in key:
            classification = 'Wi-Fi Router'
        elif 'windows' in key or 'endpoint' in key or key == 'laptop':
            classification = 'Windows Endpoint'
        else:
            classification = device_type or role or 'custom'

    icon = _ROLE_TO_ICON.get(key)
    if not icon:
        cl = classification.lower()
        if 'gateway' in cl or 'raspberry' in cl:
            icon = _ICON_GATEWAY
        elif 'router' in cl or 'wi-fi' in cl or 'wifi' in cl:
            icon = _ICON_ROUTER
        elif 'windows' in cl or 'endpoint' in cl or 'laptop' in cl:
            icon = _ICON_LAPTOP
        else:
            icon = _ICON_CUSTOM

    return {
        'name': name,
        'role': role or None,
        'device_type': device_type or key or icon,
        'type': icon,
        'classification': classification,
    }
