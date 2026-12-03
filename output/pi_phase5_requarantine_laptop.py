#!/usr/bin/env python3
"""Operator safety: re-quarantine Studio laptop after failed post-lift ML validation.

Uses the live SQLite device state (same schema as Gateway) and records an audit event.
Does not touch models, baselines, thresholds, or other devices.
"""
from __future__ import annotations

import json
import sqlite3
import subprocess
import time
import urllib.request
from pathlib import Path

IP = "172.20.0.10"
EVIDENCE = Path("/home/pi/trustedge-backups/recovery-20261108T132113Z/phase5-laptop-fail")
BASE = "http://127.0.0.1:8080/p1"


def env_password():
    env = {}
    with open("/opt/trustedge-p1-stage/lab/.env") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            env[k] = v.strip().strip('"').strip("'")
    return env["TRUSTEDGE_OPERATOR_PASSWORD"]


def http(method, path, token=None, body=None):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(BASE + path, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    with urllib.request.urlopen(req, timeout=60) as resp:
        return json.loads(resp.read().decode())


def main():
    EVIDENCE.mkdir(parents=True, exist_ok=True)

    # Snapshot evidence from inside firewall DB
    dump = subprocess.check_output(
        [
            "docker",
            "exec",
            "trustedge-lab-firewall",
            "python3",
            "-c",
            r"""
import json, sqlite3, hashlib
con=sqlite3.connect('/var/lib/trustedge/lab.sqlite')
ip='172.20.0.10'
st=json.loads(con.execute('select state from devices where ip=?', (ip,)).fetchone()[0])
wins=[{'ts':ts, **json.loads(d)} for ts,d in con.execute(
    'select ts,detail from windows where ip=? order by id desc limit 30', (ip,))]
blob=con.execute('select payload from models where ip=?', (ip,)).fetchone()[0]
print(json.dumps({
  'state_summary': {k:st.get(k) for k in (
      'ip','name','trust','desired_tier','applied_tier','anomaly_streak','normal_streak',
      'generation','epoch','model_info','detection_windows')},
  'baseline_n': len(st.get('baseline') or []),
  'rolling_n': len(st.get('rolling') or []),
  'model_sha256': hashlib.sha256(blob).hexdigest(),
  'windows': [{k:w.get(k) for k in (
      'ts','reason','score','trust','packets','ae_suppressed','desired_tier','hard')} for w in wins],
}, default=str))
""",
        ],
        text=True,
    )
    (EVIDENCE / "laptop_evidence.json").write_text(dump)
    print("evidence_written", EVIDENCE / "laptop_evidence.json")

    # Re-quarantine via Gateway-compatible DB update inside the firewall container
    # so WAL stays consistent with the process that owns the DB.
    result = subprocess.check_output(
        [
            "docker",
            "exec",
            "trustedge-lab-firewall",
            "python3",
            "-c",
            r"""
import json, sqlite3
con=sqlite3.connect('/var/lib/trustedge/lab.sqlite')
con.execute('PRAGMA journal_mode=WAL')
ip='172.20.0.10'
st=json.loads(con.execute('select state from devices where ip=?', (ip,)).fetchone()[0])
before=dict(desired_tier=st.get('desired_tier'), applied_tier=st.get('applied_tier'), trust=st.get('trust'),
            anomaly_streak=st.get('anomaly_streak'), normal_streak=st.get('normal_streak'))
st['desired_tier']='QUARANTINE'
# Keep trust as evidence of failure; clear streaks like a hard quarantine landing.
st['anomaly_streak']=0
st['normal_streak']=0
st['streak']=0
st['candidate']=None
with con:
    con.execute('update devices set state=? where ip=?', (json.dumps(st), ip))
    con.execute('insert into events(detail) values (?)', (json.dumps({
        'action':'tier_changed',
        'ip':ip,
        'previous': before.get('applied_tier') or before.get('desired_tier'),
        'tier':'QUARANTINE',
        'trust': st.get('trust'),
        'reason':'phase5_validation_failed_requarantine',
    }),))
print(json.dumps({'before':before,'after':{'desired_tier':st['desired_tier'],'trust':st['trust']}}))
""",
        ],
        text=True,
    )
    print("db_update", result.strip())

    # Restart firewall only (no volume wipe) so nftables reconcile applies QUARANTINE.
    subprocess.check_call(
        ["docker", "restart", "trustedge-lab-firewall"],
    )
    print("firewall_restarted")

    # Wait for health + API
    tok = None
    for i in range(30):
        time.sleep(2)
        try:
            tok = http(
                "POST",
                "/auth/login",
                body={"username": "operator", "password": env_password()},
            )["data"]["token"]
            break
        except Exception as e:
            print("wait_api", i, e)
    if not tok:
        raise SystemExit("API did not recover after firewall restart")

    d = http("GET", f"/devices/{IP}", token=tok)["data"]
    print(
        "post_requarantine",
        d.get("tier"),
        d.get("policy_tier"),
        d.get("trust_score"),
        d.get("desired_tier"),
        d.get("applied_tier"),
    )
    print("==== ALL DEVICES ====")
    for x in http("GET", "/devices", token=tok).get("data") or []:
        print(
            x["ip"],
            x.get("name"),
            x.get("tier"),
            x.get("trust_score"),
            "anom",
            x.get("anomaly_streak"),
        )


if __name__ == "__main__":
    main()
