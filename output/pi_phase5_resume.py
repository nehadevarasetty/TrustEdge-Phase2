#!/usr/bin/env python3
"""Resume releases from camera onward with correct post-lift time markers."""
from __future__ import annotations

import json
import sys
import time
import urllib.request

# Skip laptop (already validated TRUSTED). Start at camera.
IPS = [
    ("172.20.0.11", "Living room camera"),
    ("172.20.0.12", "Hallway thermostat"),
    ("172.20.0.13", "Guest phone"),
    ("172.20.0.14", "Office printer"),
]
BASE = "http://127.0.0.1:8080/p1"
NEED_ML = 4
POLL_SEC = 20
MAX_WAIT_SEC = 420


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


def login():
    r = http("POST", "/auth/login", body={"username": "operator", "password": env_password()})
    return r["data"]["token"]


def row_score(row):
    return row["score"] if row.get("score") is not None else row.get("anomaly")


def history(token, ip, n=50):
    return http("GET", f"/devices/{ip}/history?n={n}", token=token).get("data") or []


def device(token, ip):
    return http("GET", f"/devices/{ip}", token=token)["data"]


def wait_ml(token, ip, since_ts):
    deadline = time.time() + MAX_WAIT_SEC
    ml = []
    while time.time() < deadline:
        ml = []
        for row in history(token, ip, n=50):
            ts = row.get("ts") or ""
            if since_ts and ts < since_ts:
                continue
            score = row_score(row)
            if row.get("reason") == "ml" and score is not None:
                row = dict(row)
                row["score"] = float(score)
                ml.append(row)
        ml.sort(key=lambda r: r.get("ts") or "")
        print(f"  poll {ip}: ml={len(ml)} latest={[(r.get('ts'), r.get('score'), r.get('tier')) for r in ml[-4:]]}")
        if len(ml) >= NEED_ML:
            return ml[-NEED_ML:]
        time.sleep(POLL_SEC)
    return ml


def main():
    token = login()
    results = []
    for ip, name in IPS:
        print(f"\n==== {name} ({ip}) ====")
        before = device(token, ip)
        print("before", before.get("tier"), before.get("trust_score"), "pkts", before.get("current_packets"))
        after = before
        if before.get("tier") == "QUARANTINE":
            marker = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime())
            r = http("POST", f"/devices/{ip}/lift-quarantine", token=token, body={})
            print("lift", r.get("status"), (r.get("data") or {}).get("tier"), (r.get("data") or {}).get("trust_score"), "marker", marker)
            after = device(token, ip)
            if after.get("tier") != "CAUTIOUS" or abs(float(after.get("trust_score") or 0) - 0.55) > 1e-6:
                results.append({"ip": ip, "ok": False, "reason": "lift_state", "after": after})
                print("STOPPING")
                return 2, results
            time.sleep(5)
        elif before.get("tier") in ("CAUTIOUS", "TRUSTED"):
            marker = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime())
            print("OBSERVE", before.get("tier"), "marker", marker)
        else:
            results.append({"ip": ip, "skipped": True, "before": before})
            continue

        ml = wait_ml(token, ip, marker)
        now = device(token, ip)
        scores = [float(r["score"]) for r in ml]
        print("ml_scores", scores, "tier", now.get("tier"), "trust", now.get("trust_score"), "anom", now.get("anomaly_streak"))
        if len(ml) < NEED_ML:
            results.append({"ip": ip, "name": name, "ok": False, "reason": "no_ml", "scores": scores, "now": now})
            print("STOPPING")
            return 3, results
        if now.get("tier") == "QUARANTINE":
            results.append({"ip": ip, "name": name, "ok": False, "reason": "re_q", "scores": scores, "now": now})
            print("STOPPING")
            return 4, results
        high = sum(1 for s in scores if s >= 0.7)
        if high >= max(3, NEED_ML - 1):
            results.append({"ip": ip, "name": name, "ok": False, "reason": "high_scores", "scores": scores, "now": now})
            print("STOPPING")
            return 5, results
        print("PASS", name)
        results.append({
            "ip": ip, "name": name, "ok": True,
            "before_tier": before.get("tier"), "before_trust": before.get("trust_score"),
            "after_lift_tier": after.get("tier"), "after_lift_trust": after.get("trust_score"),
            "ml_scores": scores, "final_tier": now.get("tier"), "final_trust": now.get("trust_score"),
            "anomaly_streak": now.get("anomaly_streak"), "normal_streak": now.get("normal_streak"),
        })

    print("\n==== FINAL ====")
    for x in http("GET", "/devices", token=token).get("data") or []:
        print(x["ip"], x.get("name"), x.get("tier"), x.get("trust_score"), "anom", x.get("anomaly_streak"), "norm", x.get("normal_streak"))
    return 0, results


if __name__ == "__main__":
    code, results = main()
    print(json.dumps(results, indent=2, default=str))
    sys.exit(code)
