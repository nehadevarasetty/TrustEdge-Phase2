"""Operator command bridge: dashboard → physical Phase 1 evaluator (lift only).

Uses a host inbox directory (mounted RW into the firewall container). The
evaluator drains commands in tick() and updates authoritative SQLite + state
JSON. Does not touch Docker Gateway storage or frozen scoring algorithms.
"""
from __future__ import annotations

import json
import os
import time
import uuid
from pathlib import Path

from .physical_bridge import _env_path, _load_json, _normalize_mac
from .physical_phase1_views import physical_devices_for_dashboard

_DEFAULT_INBOX = '/var/lib/trustedge-host/physical-operator-inbox'
_DEFAULT_STATE = '/var/lib/trustedge-host/physical-phase1-state.json'


def operator_inbox_path() -> Path:
    return _env_path('TRUSTEDGE_PHYSICAL_OPERATOR_INBOX', _DEFAULT_INBOX)


def _state_path() -> Path:
    return _env_path('TRUSTEDGE_PHYSICAL_PHASE1_STATE', _DEFAULT_STATE)


def _find_physical_device(ip: str, window_seconds=None):
    ip = str(ip or '').strip()
    for d in physical_devices_for_dashboard(window_seconds=window_seconds) or []:
        if d.get('ip') == ip:
            return d
    return None


def submit_physical_lift(
    ip: str,
    *,
    reason: str,
    actor=None,
    role=None,
    window_seconds=None,
    timeout_s: float = 12.0,
) -> dict:
    """Submit a per-device physical quarantine lift and wait for authoritative state.

    Returns the refreshed physical device view. Raises ValueError on operator
    errors (not quarantined / unknown device) and TimeoutError if the evaluator
    does not apply the command in time.
    """
    reason = (reason or '').strip()
    if not isinstance(reason, str) or not 5 <= len(reason) <= 300:
        raise ValueError('provide a release reason of 5..300 characters')

    view = _find_physical_device(ip, window_seconds=window_seconds)
    if view is None:
        raise ValueError(f'physical device {ip} not found')
    if view.get('desired_tier') != 'QUARANTINE' and view.get('tier') != 'QUARANTINE':
        raise ValueError('device is not quarantined')

    mac = _normalize_mac(view.get('mac') or view.get('device_id'))
    if not mac:
        raise ValueError(f'physical device {ip} has no MAC identity')

    inbox = operator_inbox_path()
    inbox.mkdir(parents=True, exist_ok=True)
    try:
        # Firewall container (root) and evaluator (trustedge) both need access.
        os.chmod(inbox, 0o777)
    except OSError:
        pass
    cmd_id = uuid.uuid4().hex
    payload = {
        'v': 1,
        'type': 'lift_quarantine',
        'id': cmd_id,
        'mac': mac,
        'ip': ip,
        'reason': reason,
        'actor': actor,
        'role': role,
        'submitted_at': time.time(),
    }
    path = inbox / f'{cmd_id}.json'
    tmp = inbox / f'.{cmd_id}.tmp'
    tmp.write_text(json.dumps(payload, separators=(',', ':'), sort_keys=True), encoding='utf-8')
    try:
        os.chmod(tmp, 0o666)
    except OSError:
        pass
    os.replace(tmp, path)
    try:
        os.chmod(path, 0o666)
    except OSError:
        pass

    deadline = time.time() + max(2.0, float(timeout_s))
    while time.time() < deadline:
        # Prefer result sidecar written by evaluator (explicit ack).
        result_path = inbox / f'{cmd_id}.result.json'
        if result_path.is_file():
            try:
                result = json.loads(result_path.read_text(encoding='utf-8'))
            except (OSError, json.JSONDecodeError):
                result = {}
            try:
                result_path.unlink()
            except OSError:
                pass
            if result.get('status') == 'error':
                raise ValueError(result.get('message') or 'physical lift failed')
            refreshed = _find_physical_device(ip, window_seconds=window_seconds)
            if refreshed is None:
                raise ValueError(f'physical device {ip} missing after lift')
            return refreshed

        # Fallback: observe state JSON tier change for this MAC.
        state = _load_json(_state_path()) or {}
        for row in state.get('devices') or []:
            if not isinstance(row, dict):
                continue
            if _normalize_mac(row.get('mac')) != mac:
                continue
            if row.get('desired_tier') == 'CAUTIOUS' and row.get('last_lift_id') == cmd_id:
                refreshed = _find_physical_device(ip, window_seconds=window_seconds)
                if refreshed is not None:
                    return refreshed
        time.sleep(0.25)

    raise TimeoutError(
        f'physical evaluator did not acknowledge lift for {ip} within {timeout_s:.0f}s')


def submit_physical_relearn(
    ip: str,
    *,
    reason: str,
    actor=None,
    role=None,
    window_seconds=None,
    timeout_s: float = 12.0,
) -> dict:
    """Submit an authorized physical baseline relearn and wait for ack."""
    reason = (reason or '').strip()
    if not isinstance(reason, str) or not 5 <= len(reason) <= 300:
        raise ValueError('provide a relearn reason of 5..300 characters')

    view = _find_physical_device(ip, window_seconds=window_seconds)
    if view is None:
        raise ValueError(f'physical device {ip} not found')
    mac = _normalize_mac(view.get('mac') or view.get('device_id'))
    if not mac:
        raise ValueError(f'physical device {ip} has no MAC identity')

    inbox = operator_inbox_path()
    inbox.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(inbox, 0o777)
    except OSError:
        pass
    cmd_id = uuid.uuid4().hex
    payload = {
        'v': 1,
        'type': 'relearn_baseline',
        'id': cmd_id,
        'mac': mac,
        'ip': ip,
        'reason': reason,
        'actor': actor,
        'role': role,
        'submitted_at': time.time(),
    }
    path = inbox / f'{cmd_id}.json'
    tmp = inbox / f'.{cmd_id}.tmp'
    tmp.write_text(json.dumps(payload, separators=(',', ':'), sort_keys=True), encoding='utf-8')
    try:
        os.chmod(tmp, 0o666)
    except OSError:
        pass
    os.replace(tmp, path)
    try:
        os.chmod(path, 0o666)
    except OSError:
        pass

    deadline = time.time() + max(2.0, float(timeout_s))
    while time.time() < deadline:
        result_path = inbox / f'{cmd_id}.result.json'
        if result_path.is_file():
            try:
                result = json.loads(result_path.read_text(encoding='utf-8'))
            except (OSError, json.JSONDecodeError):
                result = {}
            try:
                result_path.unlink()
            except OSError:
                pass
            if result.get('status') == 'error':
                raise ValueError(result.get('message') or 'physical relearn failed')
            refreshed = _find_physical_device(ip, window_seconds=window_seconds)
            if refreshed is None:
                raise ValueError(f'physical device {ip} missing after relearn')
            return refreshed
        time.sleep(0.25)
    raise TimeoutError(
        f'physical evaluator did not acknowledge relearn for {ip} within {timeout_s:.0f}s')


def submit_physical_lift_all(
    *,
    reason: str,
    actor=None,
    role=None,
    window_seconds=None,
    timeout_s: float = 20.0,
) -> list[str]:
    """Lift every quarantined physical device. Returns list of lifted IPs."""
    lifted = []
    for d in physical_devices_for_dashboard(window_seconds=window_seconds) or []:
        if d.get('desired_tier') == 'QUARANTINE' or d.get('tier') == 'QUARANTINE':
            ip = d.get('ip')
            if not ip:
                continue
            submit_physical_lift(
                ip,
                reason=reason,
                actor=actor,
                role=role,
                window_seconds=window_seconds,
                timeout_s=timeout_s,
            )
            lifted.append(ip)
    return lifted
