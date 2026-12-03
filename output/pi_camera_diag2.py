#!/usr/bin/env python3
import subprocess
print(subprocess.check_output(["docker","exec","trustedge-lab-firewall","python3","-c", r"""
import json, pickle, sqlite3
import numpy as np
from trustedge.detection import isolation_score, score
con=sqlite3.connect('/var/lib/trustedge/lab.sqlite')
ip='172.20.0.11'
st=json.loads(con.execute('select state from devices where ip=?',(ip,)).fetchone()[0])
b=np.asarray(st['baseline'], float)
bundle=pickle.loads(con.execute('select payload from models where ip=?',(ip,)).fetchone()[0])
# score every baseline row
bs=np.array([isolation_score(bundle,r) for r in b])
print('base scores >=0.7', int((bs>=0.7).sum()), 'mean', float(bs.mean()), 'max', float(bs.max()))
i=int(np.argmax(b[:,0]))
print('maxpkt row', b[i,0], 'score', float(bs[i]), 'meansize', b[i,7], 'syn', b[i,6], 'bytes', b[i,1])
# nearest baseline to latest live
wins=[]
for ts,d in con.execute('select ts,detail from windows where ip=? order by id desc limit 10',(ip,)):
    w=json.loads(d)
    if w.get('reason')=='ml' and w.get('features'):
        wins.append(w)
live=np.asarray(wins[0]['features'], float)
d=np.linalg.norm(b-live, axis=1)
j=int(d.argmin())
print('live', live[0], live[1], live[6], live[7], 'score', isolation_score(bundle, live), 'ae', score(bundle, live))
print('nearest base idx', j, 'dist', float(d[j]), 'base', b[j,0], b[j,1], b[j,6], b[j,7], 'score', float(bs[j]))
print('destinations', st.get('destinations'))
# laptop status
st10=json.loads(con.execute('select state from devices where ip=?',('172.20.0.10',)).fetchone()[0])
print('laptop', st10.get('desired_tier'), st10.get('trust'))
for ts,d in con.execute('select ts,detail from windows where ip=? order by id desc limit 6',('172.20.0.10',)):
    w=json.loads(d)
    print('L', ts, w.get('reason'), w.get('score'), w.get('packets'), w.get('desired_tier'))
"""], text=True))
