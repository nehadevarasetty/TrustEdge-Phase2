#!/usr/bin/env python3
import hashlib
import json
import os
import subprocess

out = subprocess.check_output(
    [
        "docker",
        "exec",
        "trustedge-lab-firewall",
        "python3",
        "-c",
        r"""
import hashlib, json, sqlite3
con=sqlite3.connect('/var/lib/trustedge/lab.sqlite')
ips=['172.20.0.10','172.20.0.11','172.20.0.12','172.20.0.13','172.20.0.14']
print('LIVE')
for ip in ips:
    b=con.execute('select payload from models where ip=?', (ip,)).fetchone()[0]
    print(ip, hashlib.sha256(b).hexdigest())
print('LAPTOP_WINDOWS')
for ts,detail in con.execute('select ts,detail from windows where ip=? order by id desc limit 16', ('172.20.0.10',)):
    d=json.loads(detail)
    print(ts, {k:d.get(k) for k in ('reason','score','trust','packets','ae_suppressed','desired_tier')})
st=json.loads(con.execute('select state from devices where ip=?', ('172.20.0.10',)).fetchone()[0])
print('STATE', {k:st.get(k) for k in ('trust','desired_tier','applied_tier','anomaly_streak','normal_streak')})
print('MODEL_INFO', st.get('model_info'))
""",
    ],
    text=True,
)
print(out)
print("BACKUP")
bak = "/home/pi/trustedge-backups/recovery-20261108T132113Z/models"
for f in sorted(os.listdir(bak)):
    p = os.path.join(bak, f)
    print(f, hashlib.sha256(open(p, "rb").read()).hexdigest())
