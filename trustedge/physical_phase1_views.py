"""Dashboard views from physical-phase1-state.json (prefer over host Phase 2 overlay)."""
from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path

from .physical_bridge import (
    OBSERVATION_PHYSICAL,
    _device_is_stale,
    _env_path,
    _load_json,
    _normalize_mac,
    _registry_by_mac,
)

_DEFAULT_STATE = '/var/lib/trustedge/physical-phase1-state.json'
_DEFAULT_DEVICES = '/etc/trustedge-host/devices.json'


def physical_phase1_views(
    state_path=None,
    devices_path=None,
    *,
    window_seconds=None,
):
    """Build Phase-1-shaped device views from evaluator state JSON.

    Prefer this over host Phase 2 snapshot overlay when the physical evaluator
    has published state. Enforcement is always unavailable.
    """
    path = Path(state_path) if state_path else _env_path(
        'TRUSTEDGE_PHYSICAL_PHASE1_STATE', _DEFAULT_STATE)
    meta_path = Path(devices_path) if devices_path else _env_path(
        'TRUSTEDGE_PHYSICAL_DEVICES_PATH', _DEFAULT_DEVICES)

    state = _load_json(path)
    if not isinstance(state, dict):
        return None  # signal: evaluator state unavailable
    if state.get('schema') not in (None, 'physical-phase1-state-v1'):
        return None

    registry = _registry_by_mac(_load_json(meta_path) or {})
    evaluator_status = state.get('evaluator_status') or 'unavailable'
    degraded = evaluator_status in ('degraded', 'unavailable', 'starting')
    runtime_sklearn = state.get('sklearn_version')
    rows = state.get('devices')
    if not isinstance(rows, list):
        rows = []

    views = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        mac = _normalize_mac(row.get('mac'))
        if not mac:
            continue
        reg = registry.get(mac) or {}
        ip = row.get('last_seen_ip') or reg.get('ip')
        if ip and not str(ip).startswith('192.168.10.'):
            # Keep physical LAN filter; allow missing IP when only MAC known.
            if reg.get('ip') and str(reg['ip']).startswith('192.168.10.'):
                ip = reg['ip']
            elif ip:
                continue
        if not ip and reg.get('ip'):
            ip = reg['ip']
        if not ip:
            continue
        from .physical_identity import physical_identity_from_registry
        ident = physical_identity_from_registry(reg)
        name = ident['name'] or mac
        last_seen = row.get('last_seen') or state.get('updated_at')
        if isinstance(last_seen, (int, float)):
            last_seen = datetime.fromtimestamp(last_seen, tz=timezone.utc).isoformat()
        trust = row.get('trust')
        lifecycle = row.get('lifecycle') or 'OBSERVED'
        is_infra = (
            lifecycle == 'INFRASTRUCTURE'
            or bool(row.get('infrastructure'))
            or (ident.get('role') or '').lower().replace(' ', '-') in (
                'raspberry-pi-gateway', 'iot-gateway', 'gateway')
        )
        model_ready = False if is_infra else bool(row.get('model_ready'))
        learning = False if is_infra else bool(row.get('learning'))
        trust_available = (
            (not is_infra) and trust is not None and lifecycle == 'TRUST_EVALUATED')
        baseline_progress = int(row.get('baseline_progress') or 0)
        baseline_required = 0 if is_infra else int(row.get('baseline_required') or 50)
        # Insufficient baseline → NOT READY (never present a fabricated normal trust).
        # Infrastructure/gateway is READY as the enforcement plane — not an endpoint.
        if is_infra:
            not_ready = False
            readiness_label = 'GATEWAY'
        else:
            not_ready = (not model_ready) or learning or lifecycle in (
                'OBSERVED', 'LEARNING', 'STARTING')
            readiness_label = (
                'READY' if (model_ready and trust_available and not learning)
                else 'NOT READY')
        model_sklearn = row.get('sklearn_version') or runtime_sklearn
        enf_mode = state.get('enforcement_mode') or 'disabled'
        enf_live = bool(state.get('enforcement_live'))
        enf_available = bool(state.get('enforcement_available')) and enf_live
        views.append({
            'ip': str(ip),
            'name': name,
            'mac': mac,
            'rate': None,
            'dst': None,
            'type': ident['type'],
            'classification': ident['classification'],
            'role': ident.get('role'),
            'infrastructure': is_infra,
            'trust_score': trust if trust_available else None,
            'tier': None if is_infra else (
                row.get('desired_tier') if trust_available else None),
            'policy_tier': None,
            'desired_tier': None if is_infra else (
                row.get('desired_tier') if trust_available else None),
            'applied_tier': None,
            'trust_available': trust_available,
            'pipeline_trust': (
                'infrastructure_gateway' if is_infra else (
                    'physical_phase1' if trust_available else 'unavailable')),
            'host_runtime_observation': False,
            'physical_phase1_observation': True,
            'observation_status': 'current',
            'learning': learning,
            'is_attacking': False,
            'baseline_windows': baseline_progress if not is_infra else baseline_progress,
            'baseline_required': baseline_required,
            'baseline_remaining': (
                0 if is_infra else max(0, baseline_required - baseline_progress)),
            'baseline_complete': False if is_infra else (model_ready and not learning),
            'model_ready': model_ready,
            'not_ready': not_ready,
            'readiness_label': readiness_label,
            'sklearn_version': model_sklearn,
            'model_version': model_sklearn,
            'learning_started_at': None,
            'learning_completed_at': None,
            'current_packets': None,
            'anomaly_streak': row.get('anomaly_streak') if trust_available else None,
            'normal_streak': row.get('normal_streak') if trust_available else None,
            'normal_windows': (
                None if is_infra else int(row.get('normal_windows')
                                          or row.get('normal_windows_total') or 0)),
            'bad_windows': (
                None if is_infra else int(row.get('bad_windows')
                                          or row.get('bad_windows_total') or 0)),
            'normal_windows_total': (
                None if is_infra else int(row.get('normal_windows_total')
                                          or row.get('normal_windows') or 0)),
            'bad_windows_total': (
                None if is_infra else int(row.get('bad_windows_total')
                                          or row.get('bad_windows') or 0)),
            'latest_window_classification': (
                None if is_infra else row.get('latest_window_classification')),
            'anomaly_windows': None,
            'total_windows': None,
            'contamination': None,
            'signatures': None,
            'threshold': None,
            'sig_complete': None,
            'last_seen': last_seen,
            'first_seen': None,
            'enrollment_status': (
                'infrastructure_gateway' if is_infra else 'physical_phase1_observed'),
            'stale': bool(row.get('stale')) or _device_is_stale(last_seen, window_seconds),
            'requested_tier': None,
            'verified_tier': None,
            'enforcement_state': (
                None if is_infra else (
                    row.get('enforcement_status') or enf_mode)),
            'enforcement_pending': False,
            'enforcement_available': (
                False if is_infra else bool(
                    row.get('enforcement_kernel_verified')
                    and enf_live
                    and row.get('enforcement_available'))),
            'enforcement_eligible': (
                False if is_infra else bool(row.get('enforcement_eligible', True))),
            'enforcement_mode': enf_mode,
            'enforcement_live': enf_live,
            'enforcement_kernel_verified': (
                False if is_infra else bool(row.get('enforcement_kernel_verified'))),
            'enforcement_status': (
                None if is_infra else row.get('enforcement_status')),
            'enforcement_verified_at': (
                None if is_infra else row.get('enforcement_verified_at')),
            'enforcement_last_detail': (
                None if is_infra else row.get('enforcement_last_detail')),
            'enforcement_reason': (
                None if is_infra else (
                    row.get('last_window_reason')
                    if row.get('desired_tier') == 'QUARANTINE' else None)),
            'logical_quarantine': (
                False if is_infra else bool(
                    row.get('logical_quarantine')
                    or row.get('desired_tier') == 'QUARANTINE')),
            'restriction_status': (
                None if is_infra else (
                    row.get('restriction_status')
                    or (
                        'applied_verified'
                        if row.get('enforcement_kernel_verified') else
                        'planned'
                        if row.get('desired_tier') == 'QUARANTINE' else
                        'clear'))),
            'restriction_action': (
                None if is_infra else row.get('restriction_action')),
            'restriction_rate_pps': (
                None if is_infra else row.get('restriction_rate_pps')),
            'restriction_burst': (
                None if is_infra else row.get('restriction_burst')),
            'restriction_packets_allowed': (
                None if is_infra else row.get('restriction_packets_allowed')),
            'restriction_packets_dropped': (
                None if is_infra else row.get('restriction_packets_dropped')),
            'last_policy_verified_at': None,
            'last_enforcement_error': (
                None if is_infra else (
                    row.get('enforcement_last_detail')
                    if row.get('enforcement_sync_ok') is False else None)),
            'previous_tier': None,
            'tier_changed_at': None,
            'tier_change_reason': None,
            'device_id': mac,
            'previous_ips': [],
            'feature_schema': 'phase1-14-v1',
            'observation_context': OBSERVATION_PHYSICAL,
            'simulated': False,
            'lifecycle': 'INFRASTRUCTURE' if is_infra else lifecycle,
            'incomplete_window_count': int(row.get('incomplete_window_count') or 0),
            'last_window_reason': (
                'infrastructure_exempt' if is_infra else row.get('last_window_reason')),
            'tier_change_reason': row.get('tier_change_reason') or row.get('last_window_reason'),
            'last_lift_id': row.get('last_lift_id'),
            'last_lift_at': row.get('last_lift_at'),
            'last_lift_reason': row.get('last_lift_reason'),
            'flag_fidelity': row.get('flag_fidelity') or 'syn_only',
            'packet_size_semantics': row.get('packet_size_semantics') or 'ipv4_total_length',
            'degraded': bool(row.get('degraded')) or degraded,
            'evaluator_status': evaluator_status,
            'unavailable': {
                **({
                    'endpoint_learning':
                        'Gateway is infrastructure — endpoint baseline learning disabled',
                    'trust': 'Gateway has no endpoint trust score',
                    'tier': 'Gateway is not tiered as an endpoint',
                } if is_infra else {}),
                **({} if (
                    (not is_infra)
                    and row.get('enforcement_kernel_verified')
                    and enf_live
                ) else {
                    'enforcement': (
                        'Physical live enforcement awaiting operator activation'
                        if enf_mode in ('armed', 'disabled') else
                        'Desired quarantine not kernel-verified'
                        if row.get('desired_tier') == 'QUARANTINE' else
                        'Physical enforcement is unavailable (enforcement_available=false)'
                    ),
                }),
                **({} if (trust_available or is_infra) else {
                    'trust': 'Phase 1 trust not yet evaluated for this physical device',
                    'tier': 'Phase 1 tier unavailable until TRUST_EVALUATED',
                }),
                **({'history': 'No scored history yet'}
                   if not (trust_available or is_infra) else {}),
            },
        })

    views.sort(key=lambda v: v.get('ip') or '')
    enf_mode = state.get('enforcement_mode') or 'disabled'
    enf_live = bool(state.get('enforcement_live'))
    return {
        'evaluator_status': evaluator_status,
        'degraded': degraded,
        'enforcement_available': bool(state.get('enforcement_available')) and enf_live,
        'enforcement_mode': enf_mode,
        'enforcement_live': enf_live,
        'enforcement_plan': state.get('enforcement_plan'),
        'flag_fidelity': state.get('flag_fidelity') or 'syn_only',
        'packet_size_semantics': state.get('packet_size_semantics') or 'ipv4_total_length',
        'release_pin': state.get('release_pin'),
        'sklearn_version': runtime_sklearn,
        'devices': views,
    }


def physical_devices_for_dashboard(devices_path=None, window_seconds=None):
    """Prefer physical Phase 1 state; fall back to host overlay bridge."""
    bundle = physical_phase1_views(devices_path=devices_path, window_seconds=window_seconds)
    if bundle is not None:
        return bundle['devices']
    from .physical_bridge import physical_overlay_views
    views = physical_overlay_views(devices_path=devices_path, window_seconds=window_seconds)
    for v in views:
        v['enforcement_available'] = False
        v.setdefault('flag_fidelity', 'syn_only')
        v.setdefault('packet_size_semantics', 'ipv4_total_length')
        v.setdefault('unavailable', {})
        v['unavailable']['enforcement'] = (
            'Physical enforcement is unavailable (enforcement_available=false)')
    return views


def _iso_ts(raw):
    if raw is None or raw == '':
        return None
    if isinstance(raw, str):
        return raw
    try:
        return datetime.fromtimestamp(float(raw), tz=timezone.utc).strftime(
            '%Y-%m-%d %H:%M:%S')
    except (TypeError, ValueError, OSError, OverflowError):
        return None


def _timeline_sidecar_path():
    # Sibling of state JSON under the host bind (/var/lib/trustedge-host/...).
    # Intentionally NOT the SQLite file (null-mounted into the dashboard container).
    return _env_path(
        'TRUSTEDGE_PHYSICAL_TIMELINE_SIDECAR',
        '/var/lib/trustedge-host/physical-phase1-timeline.json',
    )


def _events_sidecar_path():
    return _env_path(
        'TRUSTEDGE_PHYSICAL_EVENTS_SIDECAR',
        '/var/lib/trustedge-host/physical-phase1-events.json',
    )


def _physical_sqlite_path():
    return _env_path(
        'TRUSTEDGE_PHYSICAL_DB',
        '/var/lib/trustedge-host/physical-phase1.sqlite',
    )


# Frozen Phase 1 anomaly threshold — do not change policy here.
_PHYSICAL_ANOMALY_THRESHOLD = 0.70
_HARD_RULE_REASONS = frozenset({'SYN_FLOOD', 'VOLUME_ANOMALY', 'PORT_SCAN'})
# Explicit persisted ML labels only — never infer ML from bare reason='scored'.
_EXPLICIT_ML_REASONS = frozenset({
    'isolation_forest',
    'ml_anomaly_observation',
    'ml_anomaly',
})


def _iso_ts_events(raw):
    return _iso_ts(raw)


def _is_hard_reason(reason):
    text = str(reason or '').strip()
    if not text:
        return False
    if text in _HARD_RULE_REASONS:
        return True
    # Exact frozen detection.py form: VPN_TUNNEL_DETECTED(<n>pkts)
    return text.startswith('VPN_TUNNEL_DETECTED')


def _is_explicit_ml_reason(reason):
    text = str(reason or '').strip()
    return text in _EXPLICIT_ML_REASONS


def _is_infrastructure_record(reg, devices_row=None):
    """Gateway / infra plane — never an endpoint anomaly event source."""
    devices_row = devices_row or {}
    if str(devices_row.get('lifecycle') or '') == 'INFRASTRUCTURE':
        return True
    if devices_row.get('infrastructure'):
        return True
    from .physical_identity import physical_identity_from_registry
    ident = physical_identity_from_registry(reg or {})
    role = (ident.get('role') or '').strip().lower().replace(' ', '-')
    if role in ('raspberry-pi-gateway', 'iot-gateway', 'gateway'):
        return True
    if ident.get('type') == 'iot-gateway':
        return True
    return False


def classify_physical_window_event(state, reason, score):
    """Map a persisted physical window to an anomaly-event descriptor or None.

    Evidence-based only (does not rewrite SQLite):
    - Named hard-rule reason → hard_rule
    - Explicit ML reason (e.g. isolation_forest) + score ≥ threshold → ml
    - Historical generic reason='scored' (or other) with score ≥ threshold → undetermined
    Incomplete/skipped / sub-threshold scores are never anomaly events.
    """
    if str(state or '') != 'COMPLETE':
        return None
    reason_text = str(reason or '').strip()
    if _is_hard_reason(reason_text):
        return {
            'event_type': 'hard_rule',
            'layer': 'hard_rule',
            'rule': reason_text,
        }
    if score is None:
        return None
    try:
        score_f = float(score)
    except (TypeError, ValueError):
        return None
    if score_f < _PHYSICAL_ANOMALY_THRESHOLD:
        return None
    if _is_explicit_ml_reason(reason_text):
        return {
            'event_type': 'ml_anomaly_observation',
            'layer': 'isolation_forest',
            'rule': reason_text,
        }
    # score ≥ threshold but no named hard rule and no explicit ML label
    return {
        'event_type': 'undetermined',
        'layer': 'undetermined',
        'rule': reason_text or 'undetermined',
    }


def _events_from_sqlite(db_path, limit, registry):
    """Read-only derivation from physical SQLite. Returns None if unavailable.

    Returns ``(events, meta)`` where meta includes total_eligible / truncated.
    """
    path = Path(db_path)
    try:
        if not path.is_file() or path.stat().st_size == 0:
            return None
    except OSError:
        return None
    try:
        import sqlite3
        # Short busy timeout: never block the dashboard API behind evaluator writes.
        conn = sqlite3.connect(f'file:{path}?mode=ro', uri=True, timeout=2.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute('PRAGMA busy_timeout=2000')
        except Exception:
            pass
    except Exception:
        return None
    try:
        cols = {r['name'] for r in conn.execute('PRAGMA table_info(devices)')}
        select_cols = ['mac', 'last_ip', 'name', 'desired_tier', 'trust']
        if 'lifecycle' in cols:
            select_cols.append('lifecycle')
        devices = {
            r['mac']: dict(r)
            for r in conn.execute(
                f"SELECT {', '.join(select_cols)} FROM devices")
        }
        infra_macs = set()
        for mac, dev in list(devices.items()):
            nm = _normalize_mac(mac)
            reg = registry.get(nm) or {}
            if _is_infrastructure_record(reg, dev):
                if nm:
                    infra_macs.add(nm)
                infra_macs.add(mac)

        has_trust = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='trust_history'"
        ).fetchone() is not None

        # Bound the page scan — never walk the entire windows table on each poll
        # (that previously blocked the API behind evaluator SQLite writers).
        scan_n = max(limit * 20, 400)
        rows = conn.execute(
            'SELECT id, mac, window_start, window_end, export_epoch, state, '
            'reason, score, packet_count FROM windows ORDER BY id DESC LIMIT ?',
            (scan_n,),
        ).fetchall()
        trust_by_window = {}
        if has_trust:
            for t in conn.execute(
                'SELECT mac, window_start, export_epoch, trust, tier, '
                'anomaly_score, reason, source, id FROM trust_history '
                "WHERE source IN ('scored_window', 'tier_transition') "
                'ORDER BY id DESC LIMIT ?',
                (max(limit * 4, 400),),
            ):
                key = (t['mac'], t['window_start'], t['export_epoch'], t['source'])
                trust_by_window.setdefault(key, dict(t))

        events = []
        seen_ids = set()
        total_eligible = 0
        skipped_unidentifiable = 0
        for w in rows:
            meta = classify_physical_window_event(
                w['state'], w['reason'], w['score'])
            if meta is None:
                continue
            mac = _normalize_mac(w['mac'])
            if not mac:
                skipped_unidentifiable += 1
                continue
            if mac in infra_macs or w['mac'] in infra_macs:
                continue
            dev = devices.get(w['mac']) or devices.get(mac) or {}
            reg = registry.get(mac) or {}
            if _is_infrastructure_record(reg, dev):
                continue
            from .physical_identity import physical_identity_from_registry
            ident = physical_identity_from_registry(reg)
            ip = (dev.get('last_ip') or reg.get('ip') or '')
            if ip and not str(ip).startswith('192.168.10.'):
                ip = reg.get('ip') or ''
            ip = str(ip).strip() if ip else ''
            # device = IPv4 when known; never invent. MAC-only rows still emit.
            total_eligible += 1
            if len(events) >= limit:
                continue
            th = trust_by_window.get(
                (w['mac'], w['window_start'], w['export_epoch'], 'scored_window')
            ) or {}
            ts = _iso_ts_events(w['window_end'] or w['window_start'])
            eid = f'phys-win-{int(w["id"])}'
            if eid in seen_ids:
                continue
            seen_ids.add(eid)
            display_name = (
                ident.get('name') or dev.get('name') or ip or mac)
            events.append({
                'id': eid,
                'window_id': int(w['id']),
                'ts': ts,
                'timestamp': ts,
                'device': ip or None,
                'device_id': mac,
                'mac': mac,
                'name': display_name,
                'layer': meta['layer'],
                'event_type': meta['event_type'],
                'score': float(w['score']) if w['score'] is not None else None,
                'anomaly_score': (
                    float(w['score']) if w['score'] is not None else None),
                'rule': meta['rule'],
                'reason': meta['rule'],
                'tier': th.get('tier'),
                'trust': th.get('trust'),
                'packets': w['packet_count'],
                'window_state': w['state'],
                'ae_suppressed': False,
                'observation_context': OBSERVATION_PHYSICAL,
            })
        # If the scan window was saturated, older eligible rows may exist.
        if len(rows) >= scan_n and total_eligible >= limit:
            total_eligible = max(total_eligible, limit + 1)

        if has_trust:
            for t in conn.execute(
                'SELECT id, mac, ts, trust, tier, anomaly_score, reason, source, '
                'window_start, window_end, export_epoch FROM trust_history '
                'WHERE source=? OR reason LIKE ? ORDER BY id DESC LIMIT ?',
                ('tier_transition', 'tier:%', limit),
            ):
                mac = _normalize_mac(t['mac'])
                if not mac:
                    skipped_unidentifiable += 1
                    continue
                if mac in infra_macs or t['mac'] in infra_macs:
                    continue
                dev = devices.get(t['mac']) or devices.get(mac) or {}
                reg = registry.get(mac) or {}
                if _is_infrastructure_record(reg, dev):
                    continue
                from .physical_identity import physical_identity_from_registry
                ident = physical_identity_from_registry(reg)
                ip = (dev.get('last_ip') or reg.get('ip') or '')
                if ip and not str(ip).startswith('192.168.10.'):
                    ip = reg.get('ip') or ''
                ip = str(ip).strip() if ip else ''
                ts = _iso_ts_events(t['ts'])
                reason = t['reason'] or 'tier_transition'
                eid = f'phys-tier-{int(t["id"])}'
                if eid in seen_ids:
                    continue
                seen_ids.add(eid)
                display_name = (
                    ident.get('name') or dev.get('name') or ip or mac)
                events.append({
                    'id': eid,
                    'window_id': None,
                    'trust_history_id': int(t['id']),
                    'ts': ts,
                    'timestamp': ts,
                    'device': ip or None,
                    'device_id': mac,
                    'mac': mac,
                    'name': display_name,
                    'layer': 'tier_transition',
                    'event_type': 'tier_transition',
                    'score': t['anomaly_score'],
                    'anomaly_score': t['anomaly_score'],
                    'rule': reason,
                    'reason': reason,
                    'tier': t['tier'],
                    'trust': t['trust'],
                    'packets': None,
                    'ae_suppressed': False,
                    'observation_context': OBSERVATION_PHYSICAL,
                })
        events.sort(key=lambda e: (e.get('ts') or '', e.get('id') or ''))
        if len(events) > limit:
            events = events[-limit:]
        meta = {
            'limit': limit,
            'returned': len(events),
            'total_eligible': total_eligible,
            'truncated': total_eligible > len(events),
            'skipped_unidentifiable': skipped_unidentifiable,
            'excluded_infrastructure': True,
            'source': 'physical-phase1.sqlite',
            'anomaly_threshold': _PHYSICAL_ANOMALY_THRESHOLD,
        }
        return events, meta
    except Exception:
        return None
    finally:
        try:
            conn.close()
        except Exception:
            pass


def _events_from_sidecar(limit, registry):
    side = _load_json(_events_sidecar_path()) or {}
    if not isinstance(side, dict) or side.get('schema') not in (
            None, 'physical-phase1-events-v1'):
        return [], {
            'limit': limit, 'returned': 0, 'total_eligible': 0,
            'truncated': False, 'source': 'sidecar_missing',
        }
    out = []
    seen = set()
    for e in side.get('events') or []:
        if not isinstance(e, dict):
            continue
        mac = _normalize_mac(e.get('mac') or e.get('device_id'))
        if not mac:
            continue
        reg = registry.get(mac) or {}
        if _is_infrastructure_record(reg, {}):
            continue
        from .physical_identity import physical_identity_from_registry
        ident = physical_identity_from_registry(reg)
        ip = e.get('device') or reg.get('ip') or ''
        if ip and not str(ip).startswith('192.168.10.'):
            ip = reg.get('ip') or ''
        ip = str(ip).strip() if ip else ''
        eid = e.get('id') or f"phys-win-{e.get('window_id')}"
        if eid in seen:
            continue
        seen.add(eid)
        row = dict(e)
        # Re-classify from persisted reason/score when present (sidecar may be stale).
        if e.get('window_state') or e.get('rule') is not None:
            cls = classify_physical_window_event(
                e.get('window_state') or 'COMPLETE',
                e.get('reason') or e.get('rule'),
                e.get('score'),
            )
            if cls is None and e.get('event_type') not in (
                    'tier_transition',):
                continue
            if cls:
                row['layer'] = cls['layer']
                row['event_type'] = cls['event_type']
                row['rule'] = cls['rule']
                row['reason'] = cls['rule']
        row['device'] = ip or None
        row['device_id'] = mac
        row['mac'] = mac
        row['name'] = ident.get('name') or row.get('name') or ip or mac
        row['observation_context'] = OBSERVATION_PHYSICAL
        out.append(row)
        if len(out) >= limit:
            break
    total = int(side.get('count') or len(out))
    return out, {
        'limit': limit,
        'returned': len(out),
        'total_eligible': total,
        'truncated': total > len(out),
        'excluded_infrastructure': True,
        'source': 'physical-phase1-events.json',
        'anomaly_threshold': _PHYSICAL_ANOMALY_THRESHOLD,
    }


def _parse_tier_arrow(reason):
    """Parse ``tier:OLD->NEW`` into (old, new) or (None, None)."""
    text = str(reason or '')
    if not text.startswith('tier:') or '->' not in text:
        return None, None
    body = text[5:]
    parts = body.split('->', 1)
    if len(parts) != 2:
        return None, None
    return parts[0].strip() or None, parts[1].strip() or None


def physical_tier_change_bundle(n=200, devices_path=None):
    """Physical tier history from trust_history + meta.operator_lift_audit.

    Never fabricates fields. Docker/lab storage is not read.
    Returns ``{events, meta}``.
    """
    limit = max(1, min(int(n or 200), 1000))
    meta_path = Path(devices_path) if devices_path else _env_path(
        'TRUSTEDGE_PHYSICAL_DEVICES_PATH', _DEFAULT_DEVICES)
    registry = _registry_by_mac(_load_json(meta_path) or {})
    path = Path(_physical_sqlite_path())
    out_meta = {
        'limit': limit,
        'returned': 0,
        'observation_context': OBSERVATION_PHYSICAL,
        'source': 'physical-phase1.sqlite',
        'trust_history_available': False,
        'lift_audit_available': False,
        'lift_audit_count': 0,
        'lift_audit_possibly_truncated': False,
    }
    try:
        if not path.is_file() or path.stat().st_size == 0:
            out_meta['error'] = 'physical_db_unavailable'
            return {'events': [], 'meta': out_meta}
    except OSError:
        out_meta['error'] = 'physical_db_unavailable'
        return {'events': [], 'meta': out_meta}
    try:
        import json
        import sqlite3
        conn = sqlite3.connect(f'file:{path}?mode=ro', uri=True, timeout=2.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute('PRAGMA busy_timeout=2000')
        except Exception:
            pass
    except Exception:
        out_meta['error'] = 'physical_db_unavailable'
        return {'events': [], 'meta': out_meta}
    events = []
    seen = set()
    try:
        has_trust = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='trust_history'"
        ).fetchone() is not None
        out_meta['trust_history_available'] = bool(has_trust)
        cols = {r['name'] for r in conn.execute('PRAGMA table_info(devices)')}
        select_cols = ['mac', 'last_ip', 'name', 'desired_tier', 'trust']
        if 'lifecycle' in cols:
            select_cols.append('lifecycle')
        devices = {
            r['mac']: dict(r)
            for r in conn.execute(
                f"SELECT {', '.join(select_cols)} FROM devices")
        }
        infra_macs = set()
        for mac, dev in list(devices.items()):
            nm = _normalize_mac(mac)
            reg = registry.get(nm) or {}
            if _is_infrastructure_record(reg, dev):
                if nm:
                    infra_macs.add(nm)
                infra_macs.add(mac)

        if has_trust:
            for t in conn.execute(
                'SELECT id, mac, ts, trust, tier, anomaly_score, reason, source '
                'FROM trust_history WHERE source=? OR reason LIKE ? '
                'ORDER BY id DESC LIMIT ?',
                ('tier_transition', 'tier:%', limit),
            ):
                mac = _normalize_mac(t['mac'])
                if not mac or mac in infra_macs or t['mac'] in infra_macs:
                    continue
                dev = devices.get(t['mac']) or devices.get(mac) or {}
                reg = registry.get(mac) or {}
                if _is_infrastructure_record(reg, dev):
                    continue
                from .physical_identity import physical_identity_from_registry
                ident = physical_identity_from_registry(reg)
                ip = (dev.get('last_ip') or reg.get('ip') or '')
                if ip and not str(ip).startswith('192.168.10.'):
                    ip = reg.get('ip') or ''
                ip = str(ip).strip() if ip else ''
                reason = t['reason'] or 'tier_transition'
                old_tier, new_tier = _parse_tier_arrow(reason)
                if new_tier is None:
                    new_tier = t['tier']
                eid = f'phys-tier-{int(t["id"])}'
                if eid in seen:
                    continue
                seen.add(eid)
                events.append({
                    'id': eid,
                    'ts': _iso_ts_events(t['ts']),
                    'timestamp': _iso_ts_events(t['ts']),
                    'device': ip or None,
                    'device_id': mac,
                    'mac': mac,
                    'name': ident.get('name') or dev.get('name') or ip or mac,
                    'old_tier': old_tier,
                    'new_tier': new_tier,
                    'tier': new_tier,
                    'trust': t['trust'],
                    'trust_score': t['trust'],
                    'anomaly_score': t['anomaly_score'],
                    'reason': reason,
                    'source': 'trust_history',
                    'observation_context': OBSERVATION_PHYSICAL,
                })

        # operator_lift_audit in meta (last ≤200 entries; len==200 ⇒ possibly truncated)
        try:
            row = conn.execute(
                "SELECT value FROM meta WHERE key='operator_lift_audit'"
            ).fetchone()
        except Exception:
            row = None
        lift_entries = []
        if row and row['value'] is not None:
            try:
                parsed = json.loads(row['value'])
                if isinstance(parsed, list):
                    lift_entries = parsed
                    out_meta['lift_audit_available'] = True
            except (TypeError, json.JSONDecodeError, ValueError):
                out_meta['lift_audit_available'] = False
        out_meta['lift_audit_count'] = len(lift_entries)
        out_meta['lift_audit_possibly_truncated'] = len(lift_entries) >= 200
        for entry in reversed(lift_entries):
            if not isinstance(entry, dict):
                continue
            mac = _normalize_mac(entry.get('mac'))
            if not mac or mac in infra_macs:
                continue
            lift_id = entry.get('id') or ''
            eid = f'phys-lift-{lift_id}' if lift_id else (
                f'phys-lift-{mac}-{entry.get("ts")}')
            if eid in seen:
                continue
            seen.add(eid)
            ip = entry.get('ip')
            ip = str(ip).strip() if ip else ''
            if ip and not ip.startswith('192.168.10.'):
                ip = ''
            ts_raw = entry.get('ts')
            row_out = {
                'id': eid,
                'ts': _iso_ts_events(ts_raw),
                'timestamp': _iso_ts_events(ts_raw),
                'device': ip or None,
                'device_id': mac,
                'mac': mac,
                'name': ip or mac,
                'old_tier': entry.get('previous_tier'),
                'new_tier': entry.get('new_tier'),
                'tier': entry.get('new_tier'),
                'trust': entry.get('trust'),
                'trust_score': entry.get('trust'),
                'reason': entry.get('reason'),
                'source': 'operator_lift_audit',
                'observation_context': OBSERVATION_PHYSICAL,
            }
            if entry.get('actor') is not None:
                row_out['actor'] = entry.get('actor')
            if entry.get('role') is not None:
                row_out['role'] = entry.get('role')
            events.append(row_out)

        events.sort(key=lambda e: (str(e.get('ts') or ''), str(e.get('id') or '')))
        if len(events) > limit:
            events = events[-limit:]
        out_meta['returned'] = len(events)
        return {'events': events, 'meta': out_meta}
    except Exception as exc:
        out_meta['error'] = f'{type(exc).__name__}'
        return {'events': [], 'meta': out_meta}
    finally:
        try:
            conn.close()
        except Exception:
            pass


def physical_anomaly_event_bundle(n=200, state_path=None, devices_path=None):
    """Return ``{events, meta}`` from physical SQLite (preferred) or sidecar."""
    limit = max(1, min(int(n or 200), 1000))
    meta_path = Path(devices_path) if devices_path else _env_path(
        'TRUSTEDGE_PHYSICAL_DEVICES_PATH', _DEFAULT_DEVICES)
    registry = _registry_by_mac(_load_json(meta_path) or {})

    from_db = _events_from_sqlite(_physical_sqlite_path(), limit, registry)
    if from_db is not None:
        events, meta = from_db
        return {'events': events, 'meta': meta}
    events, meta = _events_from_sidecar(limit, registry)
    return {'events': events, 'meta': meta}


def physical_anomaly_event_rows(n=200, state_path=None, devices_path=None):
    """Physical anomaly events from SQLite (preferred) or host events sidecar.

    Never reads Docker PostgreSQL. Never fabricates historical events.
    Infrastructure / gateway MACs are excluded (not scored endpoints).
    """
    return physical_anomaly_event_bundle(
        n=n, state_path=state_path, devices_path=devices_path).get('events') or []


def physical_history_rows_for_ip(ip, n=120, state_path=None, devices_path=None):
    """Build dashboard history rows for a physical overlay IP from evaluator state.

    Prefer real trust_history snapshots when present. For older COMPLETE windows
    without snapshots, emit anomaly-only rows (trust=null, value_kind=anomaly_score).
    Never reads Docker PostgreSQL / lab feature_windows. Never fabricates trust.
    """
    limit = max(1, min(int(n or 120), 1000))
    bundle = physical_phase1_views(state_path=state_path, devices_path=devices_path)
    if bundle is None:
        return []
    target = str(ip or '').strip()
    row = None
    for d in bundle.get('devices') or []:
        if str(d.get('ip') or '') == target:
            row = d
            break
    if row is None:
        return []

    # Prefer raw state device payload (has trust_history / window_observations).
    path = Path(state_path) if state_path else _env_path(
        'TRUSTEDGE_PHYSICAL_PHASE1_STATE', _DEFAULT_STATE)
    state = _load_json(path) or {}
    mac = _normalize_mac(row.get('mac'))
    src = None
    for d in state.get('devices') or []:
        if not isinstance(d, dict):
            continue
        if _normalize_mac(d.get('mac')) == mac:
            src = d
            break
    if src is None:
        src = {}
    # Optional host-exported sidecar (SQLite → JSON) when evaluator has not yet
    # published timeline fields into state. Never invents trust values.
    side = _load_json(_timeline_sidecar_path()) or {}
    if isinstance(side, dict):
        for d in side.get('devices') or []:
            if not isinstance(d, dict):
                continue
            if _normalize_mac(d.get('mac')) != mac:
                continue
            if not src.get('trust_history') and d.get('trust_history'):
                src = {**src, 'trust_history': d.get('trust_history')}
            if not src.get('window_observations') and d.get('window_observations'):
                src = {
                    **src,
                    'window_observations': d.get('window_observations'),
                }
            break

    out = []
    seen_ts = set()
    for snap in src.get('trust_history') or []:
        if not isinstance(snap, dict):
            continue
        trust = snap.get('trust')
        if trust is None:
            continue
        ts = _iso_ts(snap.get('ts'))
        if not ts:
            continue
        key = ('trust', ts, round(float(trust), 6))
        if key in seen_ts:
            continue
        seen_ts.add(key)
        out.append({
            'ts': ts,
            'timestamp': ts,
            'trust': float(trust),
            'trust_score': float(trust),
            'anomaly': snap.get('anomaly'),
            'tier': snap.get('tier'),
            'ae_suppressed': False,
            'hard': False,
            'reason': snap.get('reason'),
            'packets': None,
            'value_kind': 'trust',
            'source': snap.get('source') or 'scored_window',
            'mac': mac,
            'observation_context': OBSERVATION_PHYSICAL,
        })

    # Pre-snapshot windows: anomaly score only (explicitly not trust).
    for win in src.get('window_observations') or []:
        if not isinstance(win, dict):
            continue
        score = win.get('anomaly')
        if score is None and win.get('score') is not None:
            score = win.get('score')
        ts = _iso_ts(win.get('ts') or win.get('window_end') or win.get('window_start'))
        if not ts or score is None:
            continue
        key = ('anomaly', ts, round(float(score), 6))
        if key in seen_ts:
            continue
        seen_ts.add(key)
        out.append({
            'ts': ts,
            'timestamp': ts,
            'trust': None,
            'trust_score': None,
            'anomaly': float(score),
            'tier': None,
            'ae_suppressed': False,
            'hard': False,
            'reason': win.get('reason'),
            'packets': win.get('packets') or win.get('packet_count'),
            'value_kind': 'anomaly_score',
            'source': 'window_observation',
            'mac': mac,
            'observation_context': OBSERVATION_PHYSICAL,
        })

    def _sort_key(r):
        return r.get('ts') or ''

    out.sort(key=_sort_key)
    if len(out) > limit:
        out = out[-limit:]
    return out
