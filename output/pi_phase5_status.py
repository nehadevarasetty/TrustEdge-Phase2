#!/usr/bin/env python3
"""Read-only Phase 5 status + evidence snapshot (no mutations)."""
from __future__ import annotations

import json
import subprocess
import urllib.request
from pathlib import Path

BASE = "http://127.0.0.1:8080/p1"
EVIDENCE = Path("/home/pi/trustedge-backups/recovery-20261108T132113Z/phase5-laptop-fail")
IPS = [
    "172.20.0.10",
    "172.20.0.11",
    "172.20.0.12",
    "172.20.0.13",
    "172.20.0.14",
]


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
    tok = http(
        "POST",
        "/auth/login",
        body={"username": "operator", "password": env_password()},
    )["data"]["token"]
    devices = []
    for ip in IPS:
        d = http("GET", f"/devices/{ip}", token=tok)["data"]
        devices.append(d)
        print(
            ip,
            d.get("name"),
            d.get("tier"),
            "trust",
            d.get("trust_score"),
            "anom",
            d.get("anomaly_streak"),
            "norm",
            d.get("normal_streak"),
            "pkts",
            d.get("current_packets"),
        )
        if ip == "172.20.0.10":
            rows = http("GET", f"/devices/{ip}/history?n=20", token=tok).get("data") or []
            for r in rows:
                if r.get("reason") == "ml":
                    print(
                        " ",
                        r.get("ts"),
                        "anomaly",
                        r.get("anomaly"),
                        "trust",
                        r.get("trust"),
                        "pkts",
                        r.get("packets"),
                        "ae_sup",
                        r.get("ae_suppressed"),
                    )

    EVIDENCE.mkdir(parents=True, exist_ok=True)
    (EVIDENCE / "api_devices.json").write_text(json.dumps(devices, indent=2, default=str))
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
  'model_sha256': hashlib.sha256(blob).hexdigest(),
  'windows': [{k:w.get(k) for k in (
      'ts','reason','score','trust','packets','ae_suppressed','desired_tier','hard')} for w in wins],
}, default=str))
""",
        ],
        text=True,
    )
    (EVIDENCE / "laptop_evidence.json").write_text(dump)
    print("evidence", EVIDENCE)


if __name__ == "__main__":
    main()
