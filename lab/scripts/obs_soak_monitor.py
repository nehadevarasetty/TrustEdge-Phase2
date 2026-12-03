#!/usr/bin/env python3
"""2-hour Docker observation soak monitor (runs on Pi). Does not restart firewall."""
from __future__ import annotations

import json
import subprocess
import time
import urllib.request

T0 = open("/tmp/obs_soak_t0.txt").read().strip().split("=", 1)[-1].strip()
ADMIN_PASS = subprocess.check_output(
    ["docker", "exec", "trustedge-lab-firewall", "printenv", "TRUSTEDGE_ADMIN_PASSWORD"],
    text=True,
).strip()
OUT = "/tmp/obs_soak_samples.jsonl"
LOG = "/tmp/obs_soak_monitor.log"
DURATION = 2 * 60 * 60 + 120  # 2h + margin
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
    t0 = time.time()
    data = json.load(urllib.request.urlopen(req, timeout=15))
    return data, round((time.time() - t0) * 1000, 1)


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


def docker_stats() -> str:
    return subprocess.check_output(
        [
            "docker",
            "stats",
            "--no-stream",
            "--format",
            "{{.Name}}|{{.CPUPerc}}|{{.MemUsage}}|{{.MemPerc}}",
            "trustedge-lab-firewall",
            "trustedge-lab-postgres",
        ],
        text=True,
    ).strip()


def main() -> None:
    open(OUT, "w").close()
    with open(LOG, "w") as log:
        log.write(f"soak start T0={T0} duration={DURATION}s\n")

    start = time.time()
    n = 0
    prev_flush = None
    max_flush_gap = 0.0
    last_flush_advance = time.time()

    while time.time() - start < DURATION:
        n += 1
        try:
            tok = login()
            status, api_ms = get_json("/p1/status", tok)
            cap = status.get("data", {}).get("capture", {})
            flush = cap.get("flush_count")
            now = time.time()
            if prev_flush is not None and flush is not None and flush > prev_flush:
                gap = now - last_flush_advance
                if gap > max_flush_gap:
                    max_flush_gap = gap
                last_flush_advance = now
            if flush is not None:
                prev_flush = flush

            pool = psql(
                "SELECT count(*) FILTER (WHERE state='active'), "
                "count(*) FILTER (WHERE state='idle'), "
                "count(*) FILTER (WHERE state='idle in transaction'), "
                "coalesce(max(extract(epoch from now()-xact_start)) "
                "FILTER (WHERE state='idle in transaction'),0) "
                "FROM pg_stat_activity WHERE datname='trustedge' AND pid <> pg_backend_pid()"
            )
            stats = docker_stats()
            fw_up = subprocess.check_output(
                [
                    "docker",
                    "inspect",
                    "-f",
                    "{{.State.StartedAt}} {{.RestartCount}}",
                    "trustedge-lab-firewall",
                ],
                text=True,
            ).strip()

            row = {
                "n": n,
                "ts": now,
                "iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "api_ms": api_ms,
                "max_flush_gap_so_far": round(max_flush_gap, 1),
                "sec_since_flush_advance": round(now - last_flush_advance, 1),
                "capture": {
                    k: cap.get(k)
                    for k in (
                        "running",
                        "error",
                        "flush_count",
                        "windows_scored",
                        "sparse_skipped",
                        "flush_errors",
                        "dropped",
                        "worker_alive",
                        "sniffer_running",
                        "buffered_packets",
                        "last_packet_at",
                        "last_packet_src",
                        "last_window_at",
                        "last_window_ip",
                        "last_db_write_at",
                        "last_flush_at",
                        "last_flush_error",
                        "enrollment_age_sec",
                    )
                },
                "pg_pool": pool,  # active|idle|idle_in_xact|max_idle_xact_age
                "docker_stats": stats,
                "firewall_started_restarts": fw_up,
            }
            with open(OUT, "a") as f:
                f.write(json.dumps(row) + "\n")
            with open(LOG, "a") as log:
                log.write(
                    f"s{n} {row['iso']} flush={flush} scored={cap.get('windows_scored')} "
                    f"sparse={cap.get('sparse_skipped')} err={cap.get('flush_errors')} "
                    f"api_ms={api_ms} gap={row['sec_since_flush_advance']} "
                    f"maxgap={row['max_flush_gap_so_far']} pool={pool}\n"
                )
        except Exception as exc:
            with open(LOG, "a") as log:
                log.write(f"s{n} ERROR {exc}\n")
        time.sleep(INTERVAL)

    with open(LOG, "a") as log:
        log.write(f"DONE max_flush_gap={max_flush_gap}\n")


if __name__ == "__main__":
    main()
