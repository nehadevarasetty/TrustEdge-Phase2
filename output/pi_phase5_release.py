#!/usr/bin/env python3
"""Per-device quarantine lift + ML window validation on Pi localhost."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
import urllib.request

IPS = [
    ("172.20.0.10", "Studio laptop"),
    ("172.20.0.11", "Living room camera"),
    ("172.20.0.12", "Hallway thermostat"),
    ("172.20.0.13", "Guest phone"),
    ("172.20.0.14", "Office printer"),
]
BASE = "http://127.0.0.1:8080/p1"
# After lift, collect this many post-lift ML windows before judging.
NEED_ML = 4
POLL_SEC = 20
MAX_WAIT_SEC = 360  # 6 minutes per device @ 60s windows


def env_password():
    # load lab .env without printing secrets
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
    assert r["status"] == "ok", r
    return r["data"]["token"]


def device(token, ip):
    r = http("GET", f"/devices/{ip}", token=token)
    return r["data"]


def history(token, ip, n=30):
    r = http("GET", f"/devices/{ip}/history?n={n}", token=token)
    return r.get("data") or []


def lift(token, ip):
    return http("POST", f"/devices/{ip}/lift-quarantine", token=token, body={})


def row_score(row):
    """History API exposes score as `anomaly` (phase1_compat.history_rows)."""
    if row.get("score") is not None:
        return row.get("score")
    return row.get("anomaly")


def wait_ml_windows(token, ip, since_ts, need=NEED_ML):
    """Return list of post-lift ml rows (newest last) once enough collected."""
    deadline = time.time() + MAX_WAIT_SEC
    while time.time() < deadline:
        rows = history(token, ip, n=40)
        ml = []
        for row in rows:
            ts = row.get("ts") or row.get("timestamp")
            if since_ts and ts and ts < since_ts:
                continue
            score = row_score(row)
            if row.get("reason") == "ml" and score is not None:
                # normalize for downstream consumers
                row = dict(row)
                row["score"] = float(score)
                ml.append(row)
        # history often newest-last or oldest-last; normalize by ts
        ml.sort(key=lambda r: r.get("ts") or r.get("timestamp") or "")
        print(f"  poll {ip}: ml_since_lift={len(ml)} latest={[ (r.get('ts'), r.get('score'), r.get('tier') or r.get('desired_tier')) for r in ml[-3:] ]}")
        if len(ml) >= need:
            return ml[-need:]
        time.sleep(POLL_SEC)
    return ml


def main():
    token = login()
    results = []
    for ip, name in IPS:
        print(f"\n==== RELEASE {name} ({ip}) ====")
        before = device(token, ip)
        print("before", before.get("tier"), before.get("trust_score"), "anom", before.get("anomaly_streak"))
        lifted_now = False
        after = before
        if before.get("tier") == "QUARANTINE":
            r = lift(token, ip)
            print("lift", r.get("status"), r.get("message"), "tier", (r.get("data") or {}).get("tier"),
                  "trust", (r.get("data") or {}).get("trust_score"))
            after = device(token, ip)
            print("after", after.get("tier"), after.get("trust_score"))
            if after.get("tier") != "CAUTIOUS" or abs(float(after.get("trust_score") or 0) - 0.55) > 1e-6:
                print("FAIL lift did not land on CAUTIOUS@0.55")
                results.append({"ip": ip, "name": name, "ok": False, "reason": "lift_state", "after": after})
                print("STOPPING further releases")
                return 2, results
            lifted_now = True
            tc = http("GET", "/events/tier-changes", token=token).get("data") or []
            man = [x for x in tc if x.get("device") == ip and x.get("reason") == "manual lift"]
            print("manual_lift_events", len(man), "latest", man[0] if man else None)
            time.sleep(5)
            # Marker: last history row at lift time so we only count new ML windows
            baseline_hist = history(token, ip, n=5)
            marker = None
            if baseline_hist:
                # history_rows returns newest-first; take newest ts as lower bound exclusive via wait growth
                marker = baseline_hist[0].get("ts") or baseline_hist[0].get("timestamp")
        elif before.get("tier") == "CAUTIOUS":
            print("RESUME already CAUTIOUS — validate ML windows only (prior lift)")
            # Count from earliest post-quarantine ml window; use a floor far enough back
            rows = history(token, ip, n=40)
            ml_existing = [r for r in rows if r.get("reason") == "ml" and row_score(r) is not None]
            if ml_existing:
                # Sort and use ts just before the first ml so all post-lift ml count
                ml_existing.sort(key=lambda r: r.get("ts") or "")
                marker = "0000-00-00"  # include all ml rows currently retained
            else:
                marker = None
        else:
            print("SKIP unexpected tier", before.get("tier"))
            results.append({"ip": ip, "name": name, "skipped": True, "before": before})
            continue

        ml = wait_ml_windows(token, ip, since_ts=marker if before.get("tier") == "QUARANTINE" else "0000-00-00", need=NEED_ML)
        now = device(token, ip)
        scores = [float(r["score"]) for r in ml]
        print("ml_scores", scores, "final_tier", now.get("tier"), "trust", now.get("trust_score"),
              "anom", now.get("anomaly_streak"), "norm", now.get("normal_streak"))

        if len(ml) < NEED_ML:
            print("FAIL insufficient ML windows")
            results.append({"ip": ip, "name": name, "ok": False, "reason": "no_ml", "scores": scores, "now": now})
            print("STOPPING further releases")
            return 3, results
        if now.get("tier") == "QUARANTINE":
            print("FAIL re-quarantined")
            results.append({"ip": ip, "name": name, "ok": False, "reason": "re_q", "scores": scores, "now": now})
            print("STOPPING further releases")
            return 4, results
        # Persistently anomalous: majority of windows >= 0.7
        high = sum(1 for s in scores if s >= 0.7)
        if high >= max(3, NEED_ML - 1):
            print("FAIL persistently high anomaly scores", scores)
            results.append({"ip": ip, "name": name, "ok": False, "reason": "high_scores", "scores": scores, "now": now})
            print("STOPPING further releases")
            return 5, results

        print("PASS", name)
        results.append({
            "ip": ip, "name": name, "ok": True,
            "before_tier": before.get("tier"), "before_trust": before.get("trust_score"),
            "lifted_now": lifted_now,
            "after_lift_tier": after.get("tier"), "after_lift_trust": after.get("trust_score"),
            "ml_scores": scores, "final_tier": now.get("tier"), "final_trust": now.get("trust_score"),
            "anomaly_streak": now.get("anomaly_streak"), "normal_streak": now.get("normal_streak"),
        })

    # Final inventory
    print("\n==== FINAL DEVICES ====")
    for x in http("GET", "/devices", token=token).get("data") or []:
        print(x["ip"], x.get("name"), x.get("tier"), x.get("trust_score"),
              "anom", x.get("anomaly_streak"), "norm", x.get("normal_streak"))
    return 0, results


if __name__ == "__main__":
    code, results = main()
    print(json.dumps(results, indent=2, default=str))
    sys.exit(code)
