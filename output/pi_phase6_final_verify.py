#!/usr/bin/env python3
"""Phase 6 read-only verification snapshot."""
from __future__ import annotations

import hashlib
import json
import subprocess
import urllib.request
from pathlib import Path

BASE = "http://127.0.0.1:8080/p1"
BACKUP = Path("/home/pi/trustedge-backups/recovery-20261108T132113Z")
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
    # freeze
    freeze = subprocess.check_output(
        [
            "docker",
            "exec",
            "trustedge-lab-firewall",
            "python3",
            "-c",
            "from pathlib import Path; t=Path('/opt/trustedge/trustedge/detection.py').read_text();"
            "print('freeze_ok', 'refit on rolling traffic is disabled' in t);"
            "print('no_pct100', '% 100' not in t)",
        ],
        text=True,
    )
    print(freeze)

    tok = http(
        "POST",
        "/auth/login",
        body={"username": "operator", "password": env_password()},
    )["data"]["token"]
    print("login_ok", True)
    s = http("GET", "/auth/session", token=tok)
    print("session", s.get("status"), (s.get("data") or {}).get("role"))
    try:
        r = http("POST", "/auth/refresh", token=tok, body={})
        print("refresh", r.get("status"), "new_token", bool((r.get("data") or {}).get("token")))
        if (r.get("data") or {}).get("token"):
            tok = r["data"]["token"]
    except Exception as e:
        print("refresh_err", type(e).__name__, e)

    print("==== devices ====")
    for ip in IPS:
        d = http("GET", f"/devices/{ip}", token=tok)["data"]
        print(
            json.dumps(
                {
                    "ip": ip,
                    "name": d.get("name"),
                    "tier": d.get("tier"),
                    "trust": d.get("trust_score"),
                    "anom": d.get("anomaly_streak"),
                    "norm": d.get("normal_streak"),
                    "pkts": d.get("current_packets"),
                    "last_seen": d.get("last_seen"),
                }
            )
        )
        if ip == "172.20.0.10":
            rows = http("GET", f"/devices/{ip}/history?n=12", token=tok).get("data") or []
            ml = [r for r in rows if r.get("reason") == "ml"]
            scores = [r.get("anomaly") for r in ml[-8:]]
            print("laptop_recent_anomaly", scores)

    # model hashes
    out = subprocess.check_output(
        [
            "docker",
            "exec",
            "trustedge-lab-firewall",
            "python3",
            "-c",
            "import hashlib,sqlite3;\n"
            "c=sqlite3.connect('/var/lib/trustedge/lab.sqlite');\n"
            "ips=['172.20.0.10','172.20.0.11','172.20.0.12','172.20.0.13','172.20.0.14'];\n"
            "print('LIVE_MODELS');\n"
            "[print(ip, hashlib.sha256(c.execute('select payload from models where ip=?',(ip,)).fetchone()[0]).hexdigest()) for ip in ips]",
        ],
        text=True,
    )
    print(out)
    print("BACKUP_MODELS")
    for ip in IPS:
        p = BACKUP / "models" / f"{ip}.pkl"
        print(ip, hashlib.sha256(p.read_bytes()).hexdigest())

    tc = http("GET", "/events/tier-changes", token=tok).get("data") or []
    print("tier_changes_n", len(tc))
    for x in tc[:5]:
        print(x)


if __name__ == "__main__":
    main()
