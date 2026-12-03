#!/usr/bin/env python3
"""Print post-lift anomaly scores + locate DB path."""
from __future__ import annotations

import json
import subprocess
import urllib.request

BASE = "http://127.0.0.1:8080/p1"
IP = "172.20.0.10"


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
    d = http("GET", f"/devices/{IP}", token=tok)["data"]
    print(
        "device",
        d.get("tier"),
        d.get("trust_score"),
        "anom",
        d.get("anomaly_streak"),
        "norm",
        d.get("normal_streak"),
        "last_seen",
        d.get("last_seen"),
        "pkts",
        d.get("current_packets"),
    )
    rows = http("GET", f"/devices/{IP}/history?n=30", token=tok).get("data") or []
    ml = [r for r in rows if r.get("reason") == "ml"]
    print("ml_windows", len(ml))
    for r in ml:
        print(
            r.get("ts"),
            "anomaly=",
            r.get("anomaly"),
            "trust=",
            r.get("trust"),
            "tier=",
            r.get("tier"),
            "pkts=",
            r.get("packets"),
            "ae_sup=",
            r.get("ae_suppressed"),
            "hard=",
            r.get("hard"),
        )

    # Find where DB lives
    print("\n--- mounts / find db ---")
    print(subprocess.check_output(["docker", "inspect", "trustedge-lab-firewall", "--format", "{{json .Mounts}}"], text=True))
    out = subprocess.check_output(
        ["docker", "exec", "trustedge-lab-firewall", "sh", "-c", "ls -la /data /app/data /var/lib/trustedge 2>/dev/null; find / -name 'trustedge.db' 2>/dev/null | head"],
        text=True,
        stderr=subprocess.STDOUT,
    )
    print(out)


if __name__ == "__main__":
    main()
