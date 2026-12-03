#!/usr/bin/env python3
"""Export physical anomaly-eligible windows to a JSON sidecar.

Dashboard containers historically null-mount physical SQLite; this host-side
export writes /var/lib/trustedge/physical-phase1-events.json for the bind tree.

Derived only from persisted COMPLETE windows + trust_history tier transitions.
Never fabricates scores, reasons, or historical tiers. Read-only against the DB.
"""
from __future__ import annotations

import argparse
import json
import os
import sqlite3
import time
from pathlib import Path

# Frozen Phase 1 threshold (do not change policy).
ANOMALY_THRESHOLD = 0.70
HARD_RULE_REASONS = frozenset({
    'SYN_FLOOD',
    'VOLUME_ANOMALY',
    'PORT_SCAN',
})


def _iso(ts) -> str | None:
    if ts is None:
        return None
    try:
        from datetime import datetime, timezone
        return datetime.fromtimestamp(float(ts), tz=timezone.utc).strftime(
            '%Y-%m-%d %H:%M:%S')
    except (TypeError, ValueError, OSError, OverflowError):
        return None


def _is_hard_reason(reason: str | None) -> bool:
    text = str(reason or '').strip()
    if not text:
        return False
    if text in HARD_RULE_REASONS:
        return True
    return text.startswith('VPN_TUNNEL_DETECTED')


_EXPLICIT_ML_REASONS = frozenset({
    'isolation_forest',
    'ml_anomaly_observation',
    'ml_anomaly',
})


def classify_window(state: str, reason: str | None, score) -> dict | None:
    """Return event meta or None if the window is not an anomaly event.

    Evidence-based: named hard rule → hard_rule; explicit ML reason → ML;
    generic historical ``scored`` (or other) with score ≥ threshold → undetermined.
    Incomplete / skipped windows are never anomalies.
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
    if score_f < ANOMALY_THRESHOLD:
        return None
    if reason_text in _EXPLICIT_ML_REASONS:
        return {
            'event_type': 'ml_anomaly_observation',
            'layer': 'isolation_forest',
            'rule': reason_text,
        }
    return {
        'event_type': 'undetermined',
        'layer': 'undetermined',
        'rule': reason_text or 'undetermined',
    }


def _infra_macs(conn: sqlite3.Connection) -> set[str]:
    """MACs marked INFRASTRUCTURE in devices table (gateway plane)."""
    cols = {r['name'] for r in conn.execute('PRAGMA table_info(devices)')}
    out: set[str] = set()
    if 'lifecycle' in cols:
        for r in conn.execute(
            "SELECT mac FROM devices WHERE lifecycle='INFRASTRUCTURE'"
        ):
            out.add(str(r['mac']).lower())
    return out


def build_events(conn: sqlite3.Connection, limit: int = 500) -> list[dict]:
    conn.row_factory = sqlite3.Row
    cols = {r['name'] for r in conn.execute('PRAGMA table_info(devices)')}
    select = ['mac', 'last_ip', 'name', 'desired_tier', 'trust']
    if 'lifecycle' in cols:
        select.append('lifecycle')
    devices = {
        r['mac']: dict(r)
        for r in conn.execute(f"SELECT {', '.join(select)} FROM devices")
    }
    infra = _infra_macs(conn)
    has_trust = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='trust_history'"
    ).fetchone() is not None

    # Pull a generous window then filter; keep newest `limit` eligible events.
    rows = conn.execute(
        'SELECT id, mac, window_start, window_end, export_epoch, state, reason, '
        'score, packet_count FROM windows ORDER BY id DESC LIMIT ?',
        (max(limit * 8, 2000),),
    ).fetchall()

    trust_by_window: dict[tuple, dict] = {}
    if has_trust:
        for t in conn.execute(
            'SELECT mac, window_start, export_epoch, trust, tier, anomaly_score, '
            'reason, source, id FROM trust_history '
            'WHERE source IN (\'scored_window\', \'tier_transition\') '
            'ORDER BY id DESC LIMIT ?',
            (max(limit * 4, 1000),),
        ):
            key = (t['mac'], t['window_start'], t['export_epoch'], t['source'])
            trust_by_window.setdefault(key, dict(t))

    events: list[dict] = []
    seen: set[str] = set()
    for w in rows:
        mac = str(w['mac'] or '').lower()
        if mac in infra:
            continue  # gateway / infrastructure — not an endpoint anomaly source
        meta = classify_window(w['state'], w['reason'], w['score'])
        if meta is None:
            continue
        eid = f'phys-win-{int(w["id"])}'
        if eid in seen:
            continue
        seen.add(eid)
        dev = devices.get(w['mac']) or {}
        th = trust_by_window.get(
            (w['mac'], w['window_start'], w['export_epoch'], 'scored_window')) or {}
        ts = _iso(w['window_end'] or w['window_start'])
        ip = dev.get('last_ip') or None
        events.append({
            'id': eid,
            'window_id': int(w['id']),
            'ts': ts,
            'timestamp': ts,
            'device': ip,
            'device_id': mac,
            'mac': mac,
            'name': dev.get('name') or ip or mac,
            'layer': meta['layer'],
            'event_type': meta['event_type'],
            'score': float(w['score']) if w['score'] is not None else None,
            'anomaly_score': float(w['score']) if w['score'] is not None else None,
            'rule': meta['rule'],
            'reason': meta['rule'],
            'tier': th.get('tier') or None,
            'trust': th.get('trust'),
            'packets': w['packet_count'],
            'window_start': w['window_start'],
            'window_end': w['window_end'],
            'export_epoch': w['export_epoch'],
            'window_state': w['state'],
            'observation_context': 'physical_observation',
            'ae_suppressed': False,
        })
        if len(events) >= limit:
            break

    # Actual persisted tier transitions only (never inferred).
    if has_trust:
        for t in conn.execute(
            'SELECT id, mac, ts, trust, tier, anomaly_score, reason, source, '
            'window_start, window_end, export_epoch FROM trust_history '
            'WHERE source=? OR reason LIKE ? ORDER BY id DESC LIMIT ?',
            ('tier_transition', 'tier:%', limit),
        ):
            mac = str(t['mac'] or '').lower()
            if not mac or mac in infra:
                continue
            eid = f'phys-tier-{int(t["id"])}'
            if eid in seen:
                continue
            seen.add(eid)
            dev = devices.get(t['mac']) or {}
            ts = _iso(t['ts'])
            reason = t['reason'] or 'tier_transition'
            ip = dev.get('last_ip') or None
            events.append({
                'id': eid,
                'window_id': None,
                'trust_history_id': int(t['id']),
                'ts': ts,
                'timestamp': ts,
                'device': ip,
                'device_id': mac,
                'mac': mac,
                'name': dev.get('name') or ip or mac,
                'layer': 'tier_transition',
                'event_type': 'tier_transition',
                'score': t['anomaly_score'],
                'anomaly_score': t['anomaly_score'],
                'rule': reason,
                'reason': reason,
                'tier': t['tier'],
                'trust': t['trust'],
                'packets': None,
                'window_start': t['window_start'],
                'window_end': t['window_end'],
                'export_epoch': t['export_epoch'],
                'observation_context': 'physical_observation',
                'ae_suppressed': False,
            })

    # Newest last (API / UI reverse for display). Stable sort by ts then id.
    events.sort(key=lambda e: (e.get('ts') or '', e.get('id') or ''))
    if len(events) > limit:
        events = events[-limit:]
    return events


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument(
        '--db',
        default=os.environ.get(
            'TRUSTEDGE_PHYSICAL_DB', '/var/lib/trustedge/physical-phase1.sqlite'),
    )
    ap.add_argument(
        '--out',
        default=os.environ.get(
            'TRUSTEDGE_PHYSICAL_EVENTS_SIDECAR',
            '/var/lib/trustedge/physical-phase1-events.json'),
    )
    ap.add_argument('--limit', type=int, default=500)
    args = ap.parse_args()
    db = Path(args.db)
    out = Path(args.out)
    limit = max(1, min(int(args.limit), 5000))

    conn = sqlite3.connect(f'file:{db}?mode=ro', uri=True)
    conn.row_factory = sqlite3.Row
    events = build_events(conn, limit=limit)
    # watermark for notification watchers (max window id seen)
    max_win = conn.execute('SELECT COALESCE(MAX(id),0) FROM windows').fetchone()[0]
    conn.close()

    payload = {
        'schema': 'physical-phase1-events-v1',
        'exported_at': time.time(),
        'source_db': str(db),
        'anomaly_threshold': ANOMALY_THRESHOLD,
        'max_window_id': int(max_win or 0),
        'count': len(events),
        'events': events,
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_suffix(out.suffix + '.tmp')
    tmp.write_text(json.dumps(payload, separators=(',', ':')), encoding='utf-8')
    tmp.replace(out)
    print(json.dumps({
        'ok': True,
        'out': str(out),
        'count': len(events),
        'max_window_id': int(max_win or 0),
    }))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
