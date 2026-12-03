#!/usr/bin/env python3
import json
import os

from sqlalchemy import create_engine, text
from trustedge.window_counts import classify_docker_window

eng = create_engine(os.environ['TRUSTEDGE_DATABASE_URL'])
ips = ['172.20.0.10', '172.20.0.11', '172.20.0.12', '172.20.0.13', '172.20.0.14']
MID = 13086
print(f'=== SUSTAINED WINDOWS id>{MID} ===')
with eng.connect() as conn:
    for ip in ips:
        rows = list(conn.execute(
            text('SELECT id, detail FROM feature_windows WHERE ip=:ip AND id>:mid ORDER BY id'),
            {'ip': ip, 'mid': MID},
        ).mappings())
        valid = insuff = normal = mid = anom = hard = quarantined = 0
        scores = []
        feats = []
        for r in rows:
            d = r['detail'] if isinstance(r['detail'], dict) else json.loads(r['detail'])
            reason = str(d.get('reason') or '')
            score = d.get('score')
            feats_v = d.get('features') or []
            if reason == 'insufficient_packets':
                insuff += 1
                continue
            if reason == 'quarantined':
                quarantined += 1
                continue
            valid += 1
            kind = classify_docker_window(d)
            if kind == 'normal':
                normal += 1
            elif kind == 'bad':
                if d.get('hard') or reason in (
                    'SYN_FLOOD', 'VOLUME_ANOMALY', 'PORT_SCAN', 'VPN_TUNNEL_DETECTED',
                ):
                    hard += 1
                else:
                    anom += 1
            else:
                mid += 1
            if score is not None:
                scores.append(float(score))
            if feats_v:
                feats.append(feats_v)

        def avg(idx):
            vals = [f[idx] for f in feats if len(f) > idx]
            return round(sum(vals) / len(vals), 1) if vals else None

        print(
            f'{ip} total={len(rows)} valid={valid} insuff={insuff} q={quarantined} '
            f'normal={normal} mid={mid} anom={anom} hard={hard}'
        )
        if scores:
            print(
                f'  score min={min(scores):.3f} max={max(scores):.3f} '
                f'mean={sum(scores) / len(scores):.3f}'
            )
        print(
            f'  avg pkts={avg(0)} syn={avg(6)} dur={avg(2)} '
            f'dsts={avg(5)} meansz={avg(7)}'
        )
        last = []
        for r in rows[-5:]:
            d = r['detail'] if isinstance(r['detail'], dict) else json.loads(r['detail'])
            pkts = (d.get('features') or [None])[0]
            last.append(f"{r['id']}:{d.get('reason')}:{d.get('score')}:{pkts}")
        print('  last', ' | '.join(last))
