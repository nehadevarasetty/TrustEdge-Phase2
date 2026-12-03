#!/usr/bin/env python3
import json
import subprocess

SCRIPT = r"""
import json, sqlite3, pickle
import numpy as np
from trustedge.detection import isolation_score, score
from trustedge.features import FEATURE_NAMES

con = sqlite3.connect('/var/lib/trustedge/lab.sqlite')
ip = '172.20.0.10'
st = json.loads(con.execute('select state from devices where ip=?', (ip,)).fetchone()[0])
print('destinations', st.get('destinations'))
print('rate', st.get('rate'), 'type', st.get('device_type'))
b = np.asarray(st['baseline'], float)
bundle = pickle.loads(con.execute('select payload from models where ip=?', (ip,)).fetchone()[0])

rows = []
for ts, detail in con.execute('select ts,detail from windows where ip=? order by id desc limit 40', (ip,)):
    w = json.loads(detail)
    if w.get('reason') == 'ml' and w.get('features') is not None:
        rows.append((ts, w))

# pick highest score and a recent mid score
rows_sorted = sorted(rows, key=lambda x: -(x[1].get('score') or 0))
for label, (ts, w) in [('HIGH', rows_sorted[0]), ('MID', rows[0]), ('LOW', rows_sorted[-1])]:
    v = np.asarray(w['features'], float)
    # nearest baseline by euclidean
    d = np.linalg.norm(b - v, axis=1)
    i = int(d.argmin())
    nb = b[i]
    print('\n', label, ts, 'score', w.get('score'), 'ae', w.get('ae_suppressed'), 'pkts', w.get('packets'))
    print('  nearest_baseline_idx', i, 'dist', float(d[i]), 'base_pkts', float(nb[0]))
    for j, name in enumerate(FEATURE_NAMES):
        print(f'  {name:28s} live={v[j]:10.4f} base_near={nb[j]:10.4f} base_mean={b[:,j].mean():10.4f} delta_mean={v[j]-b[:,j].mean():10.4f}')
    print('  if', isolation_score(bundle, v), 'full', score(bundle, v))

# Ablation: replace live features with baseline means one-at-a-time
high = np.asarray(rows_sorted[0][1]['features'], float)
print('\nABLATION from HIGH vector (replace feat i with baseline mean):')
base_score = isolation_score(bundle, high)
print('base_high_if', base_score)
for j, name in enumerate(FEATURE_NAMES):
    v = high.copy()
    v[j] = b[:, j].mean()
    s = isolation_score(bundle, v)
    print(f'  replace {name:28s} if={s:.4f} delta={base_score-s:+.4f}')

# Replace the top offenders together
v = high.copy()
for j in (0, 1, 3, 6, 12):
    v[j] = b[:, j].mean()
print('replace pkt,bytes,iat,syn,std_iat ->', isolation_score(bundle, v))

# Compare early post-lift vs recent
print('\nEARLY vs RECENT live means')
early = [np.asarray(w['features'], float) for ts,w in rows if ts <= '2026-11-08 13:35:00' and w.get('reason')=='ml']
recent = [np.asarray(w['features'], float) for ts,w in rows if ts >= '2026-11-08 13:45:00' and w.get('reason')=='ml']
if early:
    E = np.asarray(early); print('early n', len(E), 'pkt', E[:,0].mean(), 'syn', E[:,6].mean(), 'iat', E[:,3].mean(), 'scores', np.mean([w.get('score') for ts,w in rows if ts <= '2026-11-08 13:35:00']))
if recent:
    R = np.asarray(recent); print('recent n', len(R), 'pkt', R[:,0].mean(), 'syn', R[:,6].mean(), 'iat', R[:,3].mean(), 'scores', np.mean([w.get('score') for ts,w in rows if ts >= '2026-11-08 13:45:00']))
"""

print(subprocess.check_output(["docker", "exec", "trustedge-lab-firewall", "python3", "-c", SCRIPT], text=True))
