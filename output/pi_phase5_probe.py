#!/usr/bin/env python3
"""Diagnose post-lift history/score visibility for Phase 5."""
from __future__ import annotations

import json
import sqlite3
import subprocess
import urllib.request

IPS = [
    "172.20.0.10",
    "172.20.0.11",
    "172.20.0.12",
    "172.20.0.13",
    "172.20.0.14",
]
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
    tok = http(
        "POST",
        "/auth/login",
        body={"username": "operator", "password": env_password()},
    )["data"]["token"]

    for ip in IPS:
        d = http("GET", f"/devices/{ip}", token=tok)["data"]
        print(
            "DEVICE",
            ip,
            d.get("tier"),
            d.get("trust_score"),
            "anom",
            d.get("anomaly_streak"),
            "norm",
            d.get("normal_streak"),
            "pkts",
            d.get("current_packets"),
            "last_seen",
            d.get("last_seen"),
        )
        rows = http("GET", f"/devices/{ip}/history?n=20", token=tok).get("data") or []
        print(" history_n", len(rows), "keys", list(rows[0].keys()) if rows else None)
        for r in rows[-10:]:
            print(
                " ",
                {
                    k: r.get(k)
                    for k in (
                        "ts",
                        "timestamp",
                        "reason",
                        "score",
                        "anomaly_score",
                        "tier",
                        "desired_tier",
                        "trust",
                        "trust_score",
                        "packets",
                    )
                },
            )

    # DB windows for laptop
    db = "/var/lib/docker/volumes/lab_lab-db/_data/trustedge.db"
    # Prefer docker exec into gateway/api container that mounts db
    print("\n--- sqlite windows sample via docker ---")
    cmd = [
        "docker",
        "exec",
        "lab-gateway-1",
        "python3",
        "-c",
        """
import sqlite3, json
c=sqlite3.connect('/data/trustedge.db')
c.row_factory=sqlite3.Row
for ip in ['172.20.0.10']:
  rows=c.execute('select ts, reason, score, tier, trust, packets from windows where ip=? order by ts desc limit 12', (ip,)).fetchall()
  print(ip, 'windows', len(rows))
  for r in rows:
    print(dict(r))
  # table schema
  cols=c.execute(\"pragma table_info(windows)\").fetchall()
  print('schema', [tuple(x) for x in cols])
""",
    ]
    try:
        print(subprocess.check_output(cmd, text=True, stderr=subprocess.STDOUT))
    except subprocess.CalledProcessError as e:
        print("gateway sqlite failed", e.output)
        # try api container path variants
        for name in ("lab-api-1", "lab-phase1-api-1", "lab-p1-api-1"):
            try:
                out = subprocess.check_output(
                    ["docker", "ps", "--format", "{{.Names}}"], text=True
                )
                print("containers", out)
                break
            except Exception as ex:
                print(ex)

    print("--- docker ps ---")
    print(subprocess.check_output(["docker", "ps", "--format", "{{.Names}}\t{{.Status}}"], text=True))


if __name__ == "__main__":
    main()
