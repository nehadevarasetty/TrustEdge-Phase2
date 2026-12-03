#!/usr/bin/env python3
"""Export physical window observations (+ trust_history if present) to a JSON sidecar.

Dashboard containers null-mount physical SQLite; this host-side export writes
/var/lib/trustedge/physical-phase1-timeline.json for the bind-mounted host tree.

Never fabricates trust. Read-only against the physical DB.
"""
from __future__ import annotations

import argparse
import json
import os
import sqlite3
import time
from pathlib import Path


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
            'TRUSTEDGE_PHYSICAL_TIMELINE_SIDECAR',
            '/var/lib/trustedge/physical-phase1-timeline.json'),
    )
    ap.add_argument('--limit', type=int, default=120)
    args = ap.parse_args()
    db = Path(args.db)
    out = Path(args.out)
    limit = max(1, min(int(args.limit), 1000))

    uri = f'file:{db}?mode=ro'
    conn = sqlite3.connect(uri, uri=True)
    conn.row_factory = sqlite3.Row
    devices = []
    macs = [
        r['mac'] for r in conn.execute(
            "SELECT mac FROM devices WHERE lifecycle != 'INFRASTRUCTURE' "
            "OR lifecycle IS NULL")
    ]
    # Also include any mac that only appears in windows.
    for r in conn.execute('SELECT DISTINCT mac FROM windows'):
        if r['mac'] not in macs:
            macs.append(r['mac'])

    has_trust = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='trust_history'"
    ).fetchone() is not None

    for mac in macs:
        row = conn.execute(
            'SELECT mac, last_ip, trust, desired_tier FROM devices WHERE mac=?',
            (mac,),
        ).fetchone()
        wins = conn.execute(
            'SELECT state, reason, score, packet_count, window_start, window_end '
            'FROM windows WHERE mac=? AND state=? ORDER BY id DESC LIMIT ?',
            (mac, 'COMPLETE', limit),
        ).fetchall()
        wins = list(reversed(wins))
        trust_rows = []
        if has_trust:
            trust_rows = [
                dict(r) for r in conn.execute(
                    'SELECT ts, trust, tier, anomaly_score AS anomaly, reason, '
                    'source FROM trust_history WHERE mac=? '
                    'ORDER BY ts DESC, id DESC LIMIT ?',
                    (mac, limit),
                )
            ]
            trust_rows = list(reversed(trust_rows))
            for t in trust_rows:
                t['value_kind'] = 'trust'
        obs = []
        for w in wins:
            obs.append({
                'ts': w['window_end'] or w['window_start'],
                'window_start': w['window_start'],
                'window_end': w['window_end'],
                'anomaly': w['score'],
                'packets': w['packet_count'],
                'reason': w['reason'],
                'state': w['state'],
                'trust': None,
                'value_kind': 'anomaly_score',
            })
        devices.append({
            'mac': mac,
            'last_seen_ip': (dict(row).get('last_ip') if row else None),
            'trust_history': trust_rows,
            'window_observations': obs,
        })
    conn.close()

    payload = {
        'schema': 'physical-phase1-timeline-v1',
        'exported_at': time.time(),
        'source_db': str(db),
        'devices': devices,
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_suffix(out.suffix + '.tmp')
    tmp.write_text(json.dumps(payload, separators=(',', ':')), encoding='utf-8')
    tmp.replace(out)
    print(json.dumps({
        'ok': True,
        'out': str(out),
        'devices': len(devices),
        'trust_table': has_trust,
    }))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
