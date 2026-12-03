#!/usr/bin/env python3
"""30-minute Docker observation continuity monitor (runs on Pi)."""
from __future__ import annotations

import json
import os
import subprocess
import time
import urllib.request

T0 = open("/tmp/obs_val_t0.txt").read().strip().split("=", 1)[-1].strip()
ADMIN_PASS = subprocess.check_output(
    ["docker", "exec", "trustedge-lab-firewall", "printenv", "TRUSTEDGE_ADMIN_PASSWORD"],
    text=True,
).strip()
OUT = "/tmp/obs_val_samples.jsonl"
LOG = "/tmp/obs_val_monitor.log"
DURATION_SEC = 31 * 60
INTERVAL = 60


def login() -> str:
    req = urllib.request.Request(
        "http://127.0.0.1:5001/p1/auth/login",
        data=json.dumps({"username": "admin", "password": ADMIN_PASS}).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    return json.load(urllib.request.urlopen(req, timeout=10))["data"]["token"]


def get_json(path: str, token: str):
    req = urllib.request.Request(
        f"http://127.0.0.1:5001{path}",
        headers={"Authorization": f"Bearer {token}"},
    )
    return json.load(urllib.request.urlopen(req, timeout=15))


def psql(sql: str) -> str:
    return subprocess.check_output(
        [
            "docker",
            "exec",
            "trustedge-lab-postgres",
            "psql",
            "-U",
            "trustedge",
            "-d",
            "trustedge",
            "-t",
            "-A",
            "-F",
            "|",
            "-c",
            sql,
        ],
        text=True,
    ).strip()


def main() -> None:
    open(OUT, "w").close()
    with open(LOG, "w") as log:
        log.write(f"monitor start T0={T0}\n")
    start = time.time()
    n = 0
    while time.time() - start < DURATION_SEC:
        n += 1
        try:
            tok = login()
            status = get_json("/p1/status", tok)
            cap = status.get("data", {}).get("capture", {})
            idle = psql(
                "SELECT coalesce(max(extract(epoch from now()-xact_start)),0) "
                "FROM pg_stat_activity WHERE datname='trustedge' "
                "AND state='idle in transaction'"
            )
            wins = psql(
                f"SELECT ip, count(*), "
                f"count(*) FILTER (WHERE detail->>'reason'='insufficient_packets'), "
                f"count(*) FILTER (WHERE detail->>'reason'='ml' AND (detail->>'score')::float < 0.5), "
                f"count(*) FILTER (WHERE detail->>'reason'='ml' AND (detail->>'score')::float >= 0.5 "
                f"AND (detail->>'score')::float < 0.7), "
                f"count(*) FILTER (WHERE detail->>'reason'='ml' AND (detail->>'score')::float >= 0.7), "
                f"count(*) FILTER (WHERE detail->>'reason'='quarantined') "
                f"FROM feature_windows WHERE ts >= '{T0}'::timestamptz GROUP BY ip ORDER BY ip"
            )
            gaps = psql(
                f"WITH w AS ("
                f"  SELECT ip, ts, lag(ts) OVER (PARTITION BY ip ORDER BY ts) AS prev "
                f"  FROM feature_windows WHERE ts >= '{T0}'::timestamptz"
                f") SELECT ip, coalesce(max(extract(epoch from ts-prev)),0) "
                f"FROM w GROUP BY ip ORDER BY ip"
            )
            row = {
                "n": n,
                "ts": time.time(),
                "iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "max_idle_xact_sec": float(idle or 0),
                "capture": {
                    k: cap.get(k)
                    for k in (
                        "running",
                        "flush_count",
                        "windows_scored",
                        "sparse_skipped",
                        "flush_errors",
                        "dropped",
                        "worker_alive",
                        "sniffer_running",
                        "buffered_packets",
                        "last_packet_src",
                        "last_flush_error",
                    )
                },
                "windows": wins,
                "max_gap_sec": gaps,
            }
            with open(OUT, "a") as f:
                f.write(json.dumps(row) + "\n")
            with open(LOG, "a") as log:
                log.write(
                    f"sample {n} {row['iso']} flush={cap.get('flush_count')} "
                    f"scored={cap.get('windows_scored')} sparse={cap.get('sparse_skipped')} "
                    f"err={cap.get('flush_errors')} idle={row['max_idle_xact_sec']:.2f}\n"
                )
        except Exception as exc:
            with open(LOG, "a") as log:
                log.write(f"sample {n} ERROR {exc}\n")
        time.sleep(INTERVAL)
    with open(LOG, "a") as log:
        log.write("DONE\n")


if __name__ == "__main__":
    main()
