#!/usr/bin/env python3
import subprocess

print(
    subprocess.check_output(
        [
            "docker",
            "run",
            "--rm",
            "-v",
            "lab_lab-db:/data:ro",
            "-v",
            "/opt/trustedge-p1-stage/trustedge:/opt/trustedge/trustedge:ro",
            "-e",
            "PYTHONPATH=/opt/trustedge",
            "--entrypoint",
            "python3",
            "trustedge-lab-firewall:local",
            "-c",
            r"""
import json, sqlite3
from trustedge.detection import train_if, isolation_score
con=sqlite3.connect('/data/lab.sqlite')
st=json.loads(con.execute('select state from devices where ip=?',('172.20.0.11',)).fetchone()[0])
b=st['baseline']; device=dict(st); device['model_contamination']=0.0167
plain=train_if(b, device, densify_volume_tail=False)
dense=train_if(b, device, densify_volume_tail=True)
print('densified', dense['calibration'].get('densified'))
i=0
for ts,d in con.execute('select ts,detail from windows where ip=? order by id desc limit 12',('172.20.0.11',)):
    w=json.loads(d)
    if w.get('reason')=='ml' and w.get('features'):
        v=w['features']
        print(ts, 'plain', isolation_score(plain,v), 'dense', isolation_score(dense,v), 'pkts', w.get('packets'))
        i+=1
# also maxpkt baseline row
import numpy as np
X=np.asarray(b,float)
j=int(np.argmax(X[:,0]))
print('base_maxpkt plain', isolation_score(plain,X[j]), 'dense', isolation_score(dense,X[j]), 'pkts', X[j,0])
""",
        ],
        text=True,
    )
)
