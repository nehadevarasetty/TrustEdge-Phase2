#!/usr/bin/env python3
import json
import subprocess

script = r"""
import json, sqlite3, collections, pickle
import numpy as np
con=sqlite3.connect('/var/lib/trustedge/lab.sqlite')
st=json.loads(con.execute('select state from devices where ip=?',('172.20.0.10',)).fetchone()[0])
b=np.asarray(st['baseline'], float)
print('baseline_n', len(b))
print('pkt_mean', float(b[:,0].mean()), 'median', float(np.median(b[:,0])), 'std', float(b[:,0].std()))
print('first10_mean', float(b[:10,0].mean()), 'mid10', float(b[20:30,0].mean()), 'last10', float(b[-10:,0].mean()))
c=collections.Counter(int(x) for x in b[:,0])
print('hist', dict(sorted(c.items())))
# scaler means vs baseline means
blob=con.execute('select payload from models where ip=?',('172.20.0.10',)).fetchone()[0]
bundle=pickle.loads(blob)
print('scaler_mean', [round(float(x),4) for x in bundle['scaler'].mean_])
print('baseline_mean', [round(float(x),4) for x in b.mean(0)])
print('scaler_vs_base_delta0', float(bundle['scaler'].mean_[0]-b.mean(0)[0]))
# AE: score high-pkt synthetic vs mid
from trustedge.detection import isolation_score, score
# take a baseline vector and scale packets
base=b[np.argmin(np.abs(b[:,0]-np.median(b[:,0])))].copy()
for pkts in [20,32,45,55,65,75]:
    v=base.copy(); v[0]=pkts; v[1]=pkts*float(base[7] if base[7] else 78)
    ifv=isolation_score(bundle,v)
    fin,sup=score(bundle,v)
    print(f'synth pkts={pkts} if={ifv} final={fin} ae_sup={sup}')
# quarantined devices: baseline pkt vs q window pkt / mean_size
for ip in ['172.20.0.11','172.20.0.12','172.20.0.13','172.20.0.14']:
    st=json.loads(con.execute('select state from devices where ip=?',(ip,)).fetchone()[0])
    b=np.asarray(st['baseline'],float)
    rows=con.execute('select detail from windows where ip=? order by id desc limit 5',(ip,)).fetchall()
    qfeats=[]
    for (d,) in rows:
        w=json.loads(d)
        if w.get('features'): qfeats.append(w['features'])
    q=np.asarray(qfeats,float) if qfeats else None
    print(ip, 'base_pkt', float(b[:,0].mean()), 'base_meansize', float(b[:,7].mean()),
          'q_pkt', None if q is None else float(q[:,0].mean()),
          'q_meansize', None if q is None else float(q[:,7].mean()))
"""

print(subprocess.check_output(["docker","exec","trustedge-lab-firewall","python3","-c",script], text=True))
print("--- traffic_gen ---")
print(subprocess.check_output(["docker","exec","trustedge-lab-laptop","cat","/traffic_gen.sh"], text=True))
