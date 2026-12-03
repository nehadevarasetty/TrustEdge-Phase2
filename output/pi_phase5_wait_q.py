#!/usr/bin/env python3
"""Poll until laptop re-enters QUARANTINE via existing trust logic (read-only otherwise)."""
from __future__ import annotations

import json
import time
import urllib.request

BASE = "http://127.0.0.1:8080/p1"
IP = "172.20.0.10"
MAX_WAIT = 600
POLL = 20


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
    deadline = time.time() + MAX_WAIT
    while time.time() < deadline:
        d = http("GET", f"/devices/{IP}", token=tok)["data"]
        print(
            time.strftime("%H:%M:%S"),
            d.get("tier"),
            "trust",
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
        if d.get("tier") == "QUARANTINE":
            print("REQUARANTINED_VIA_TRUST_LOGIC")
            # final inventory
            for x in http("GET", "/devices", token=tok).get("data") or []:
                print(
                    x["ip"],
                    x.get("name"),
                    x.get("tier"),
                    x.get("trust_score"),
                )
            return 0
        time.sleep(POLL)
    print("TIMEOUT_STILL_CAUTIOUS")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
