#!/usr/bin/env python3
import json
import subprocess

SCRIPT = r"""
import json, pickle, sqlite3, hashlib
import numpy as np
from trustedge.detection import isolation_score, train_if, densify_baseline_vectors
from trustedge.features import FEATURE_NAMES

con=sqlite3.connect('/var/lib/trustedge/lab.sqlite')
ip='172.20.0.11'
st=json.loads(con.execute('select state from devices where ip=?',(ip,)).fetchone()[0])
b=np.asarray(st['baseline'], float)
bundle=pickle.loads(con.execute('select payload from models where ip=?',(ip,)).fetchone()[0])
print('tier', st.get('desired_tier'), 'trust', st.get('trust'), 'has_ae', 'ae_model' in bundle)
print('base pkt', b[:,0].mean(), b[:,0].min(), b[:,0].max(), 'meansize', b[:,7].mean())
wins=[]
for ts,d in con.execute('select ts,detail from windows where ip=? order by id desc limit 20',(ip,)):
    w=json.loads(d); w['ts']=ts; wins.append(w)
ml=[w for w in wins if w.get('reason')=='ml' and w.get('features')]
print('ml_n', len(ml))
for w in reversed(ml[-8:]):
    v=np.asarray(w['features'], float)
    print(w['ts'], 'score', w.get('score'), 'pkts', w.get('packets'), 'ae', w.get('ae_suppressed'),
          'feat0', v[0], 'meansize', v[7], 'bytes', v[1], 'syn', v[6], 'iat', v[3])
if ml:
    X=np.asarray([w['features'] for w in ml], float)
    z=np.abs((X.mean(0)-b.mean(0))/np.where(b.std(0)<1e-9,1,b.std(0)))
    print('worst', FEATURE_NAMES[int(z.argmax())], float(z.max()), 'z', [round(float(x),2) for x in z])
    print('corr_pkt', float(np.corrcoef(X[:,0],[isolation_score(bundle,r) for r in X])[0,1]))
# Would densify help?
device=dict(st)
device['model_contamination']=device.get('model_contamination') or 0.0167
plain=train_if(b, device, densify_volume_tail=False)
dense=train_if(b, device, densify_volume_tail=True)
if ml:
    live=np.asarray(ml[0]['features'], float)
    print('latest live plain', isolation_score(plain, live), 'dense', isolation_score(dense, live), 'current', isolation_score(bundle, live))
    print('dense densified', dense['calibration'].get('densified'))
"""
print(subprocess.check_output(["docker","exec","trustedge-lab-firewall","python3","-c",SCRIPT], text=True))
