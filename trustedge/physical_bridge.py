"""Read-only bridge: host eth1 runtime snapshot → Phase 1 dashboard device views.

Does NOT write PostgreSQL, enroll into Gateway/NftPolicy, or recompute ML/trust.
Host candidate-runtime trust/tier are intentionally omitted from Phase 1 fields;
the dashboard must show them as unavailable until a native Phase 1 cutover.
"""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path

# Keep in sync with phase1_compat.OBSERVATION_PHYSICAL (avoid import cycle).
OBSERVATION_PHYSICAL = 'physical_observation'

_DEFAULT_SNAPSHOT = '/var/lib/trustedge-host/phase2-dashboard-state.json'
_DEFAULT_DEVICES = '/etc/trustedge-host/devices.json'


def _parse_ts(value):
    if not value:
        return None
    text = str(value).replace('T', ' ').replace('Z', '')
    if '.' in text:
        text = text.split('.', 1)[0]
    try:
        dt = datetime.strptime(text.strip(), '%Y-%m-%d %H:%M:%S')
    except ValueError:
        try:
            dt = datetime.fromisoformat(str(value).replace('Z', '+00:00'))
        except ValueError:
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _device_is_stale(last_seen, window_seconds=None):
    ts = _parse_ts(last_seen)
    if ts is None:
        return True
    try:
        cadence = float(window_seconds) if window_seconds not in (None, '') else 60.0
    except (TypeError, ValueError):
        cadence = 60.0
    cadence = max(5.0, min(cadence, 600.0))
    age = (datetime.now(timezone.utc) - ts).total_seconds()
    return age > (cadence * 3.0)


def _env_path(name, default):
    raw = (os.environ.get(name) or '').strip()
    return Path(raw) if raw else Path(default)


def _normalize_mac(value):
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


def _load_json(path: Path):
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding='utf-8'))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None


def _registry_by_mac(devices_doc):
    """Map normalized MAC → registry fields from /etc/trustedge devices.json."""
    out = {}
    if not isinstance(devices_doc, dict):
        return out
    devices = devices_doc.get('devices')
    if isinstance(devices, dict):
        records = devices.values()
    elif isinstance(devices, list):
        records = devices
    else:
        return out
    for rec in records:
        if not isinstance(rec, dict):
            continue
        mac = _normalize_mac(rec.get('mac'))
        if not mac:
            continue
        ip = rec.get('ip')
        ip = str(ip).strip() if ip else None
        out[mac] = {
            'name': (rec.get('name') or '').strip() or mac,
            'ip': ip,
            'role': rec.get('role'),
            'device_type': rec.get('device_type'),
            'classification': rec.get('classification'),
        }
    return out


def physical_overlay_views(
    snapshot_path=None,
    devices_path=None,
    *,
    now=None,
    window_seconds=None,
):
    """Return Phase-1-shaped device dicts for Physical Device Observation mode.

    Only devices that are both registered in devices.json and marked
    ``observation: current`` in the host runtime snapshot are included.
    """
    snap_path = Path(snapshot_path) if snapshot_path else _env_path(
        'TRUSTEDGE_PHYSICAL_SNAPSHOT_PATH', _DEFAULT_SNAPSHOT)
    meta_path = Path(devices_path) if devices_path else _env_path(
        'TRUSTEDGE_PHYSICAL_DEVICES_PATH', _DEFAULT_DEVICES)

    registry = _registry_by_mac(_load_json(meta_path) or {})
    if not registry:
        return []

    snapshot = _load_json(snap_path)
    if not isinstance(snapshot, dict):
        return []
    rows = snapshot.get('devices')
    if not isinstance(rows, list):
        return []

    generated_at = snapshot.get('generated_at')
    views = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        if row.get('observation') != 'current':
            continue
        mac = _normalize_mac(row.get('mac') or row.get('device_id'))
        if not mac or mac not in registry:
            continue
        reg = registry[mac]
        ip = reg.get('ip') or row.get('ip')
        if not ip or not str(ip).startswith('192.168.10.'):
            # Physical mode filter is IP-prefix based; require IoT LAN address.
            continue
        last_seen = row.get('last_window_end') or generated_at
        from .physical_identity import physical_identity_from_registry
        ident = physical_identity_from_registry(reg)
        name = ident['name'] or row.get('name') or ip
        views.append({
            'ip': str(ip),
            'name': name,
            'mac': mac,
            'rate': None,
            'dst': None,
            'type': ident['type'],
            'classification': ident['classification'],
            'role': ident.get('role'),
            # Phase 1 pipeline trust is not available via this bridge.
            'trust_score': None,
            'tier': None,
            'policy_tier': None,
            'desired_tier': None,
            'applied_tier': None,
            'trust_available': False,
            'pipeline_trust': 'unavailable',
            'host_runtime_observation': True,
            'observation_status': 'current',
            'learning': False,
            'is_attacking': False,
            'baseline_windows': 0,
            'baseline_required': None,
            'baseline_remaining': None,
            'baseline_complete': False,
            'learning_started_at': None,
            'learning_completed_at': None,
            'current_packets': None,
            'anomaly_streak': None,
            'normal_streak': None,
            'anomaly_windows': None,
            'total_windows': None,
            'contamination': None,
            'signatures': None,
            'threshold': None,
            'sig_complete': None,
            'last_seen': last_seen,
            'first_seen': None,
            'enrollment_status': 'host_runtime_observed',
            'stale': _device_is_stale(last_seen, window_seconds),
            'requested_tier': None,
            'verified_tier': None,
            'enforcement_state': None,
            'enforcement_pending': False,
            'last_policy_verified_at': None,
            'last_enforcement_error': None,
            'previous_tier': None,
            'tier_changed_at': None,
            'tier_change_reason': None,
            'device_id': row.get('device_id') or mac,
            'previous_ips': [],
            'model_ready': False,
            'feature_schema': None,
            'observation_context': OBSERVATION_PHYSICAL,
            'simulated': False,
            'host_baseline_status': row.get('baseline_status'),
            'host_last_window_end': row.get('last_window_end'),
            'snapshot_generated_at': generated_at,
            'unavailable': {
                'trust': 'Phase 1 Gateway pipeline trust not attached for host-runtime overlay',
                'tier': 'Phase 1 tier unavailable — host candidate runtime values are not shown as Phase 1 trust',
                'history': 'No Phase 1 window history in PostgreSQL for this overlay device',
                'enforcement': 'Physical quarantine/enforcement not driven by this dashboard bridge',
            },
        })

    # Stable order by IP.
    views.sort(key=lambda v: v.get('ip') or '')
    _ = now  # optional clock injection for tests
    return views


def is_physical_overlay_ip(ip, views=None):
    """True when ip is served only via the host overlay (not Gateway storage)."""
    if views is None:
        views = physical_overlay_views()
    return any(v.get('ip') == ip for v in views)
