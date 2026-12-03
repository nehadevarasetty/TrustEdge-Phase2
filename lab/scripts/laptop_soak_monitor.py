#!/usr/bin/env python3
"""30–60 min physical Windows laptop soak monitor (runs on Pi)."""
from __future__ import annotations

import json
import shutil
import subprocess
import time
import urllib.request

MAC = "84:2a:fd:92:ae:91"
IP_HINT = "192.168.10.79"
T0 = open("/tmp/laptop_soak_t0.txt").read().strip().split("=", 1)[-1].strip()
OUT = "/tmp/laptop_soak_samples.jsonl"
LOG = "/tmp/laptop_soak_monitor.log"
DURATION = 45 * 60  # 45 minutes
INTERVAL = 60


def sh(cmd: str) -> str:
    return subprocess.check_output(cmd, shell=True, text=True, stderr=subprocess.STDOUT)


def admin_pass() -> str:
    return sh("docker exec trustedge-lab-firewall printenv TRUSTEDGE_ADMIN_PASSWORD").strip()


def login() -> str:
    req = urllib.request.Request(
        "http://127.0.0.1:5001/p1/auth/login",
        data=json.dumps({"username": "admin", "password": admin_pass()}).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    return json.load(urllib.request.urlopen(req, timeout=10))["data"]["token"]


def api_devices(tok: str):
    req = urllib.request.Request(
        "http://127.0.0.1:5001/p1/devices",
        headers={"Authorization": f"Bearer {tok}"},
    )
    raw = json.load(urllib.request.urlopen(req, timeout=20))
    devs = raw.get("data", raw)
    if isinstance(devs, dict):
        devs = devs.get("devices", [])
    return [d for d in devs if isinstance(d, dict)]


def refresh_sqlite():
    sh(
        "docker run --rm -u root -v /var/lib/trustedge:/data:ro -v /tmp:/out alpine "
        "sh -c 'cp /data/physical-phase1.sqlite /out/phys_laptop.sqlite && chmod 644 /out/phys_laptop.sqlite'"
    )


def sqlite_stats():
    import sqlite3

    c = sqlite3.connect("/tmp/phys_laptop.sqlite")
    c.row_factory = sqlite3.Row
    dev = c.execute("select * from devices where mac=?", (MAC,)).fetchone()
    recent = list(
        c.execute(
            "select id, window_start, window_end, state, reason, packet_count, score "
            "from windows where mac=? order by id desc limit 5",
            (MAC,),
        )
    )
    since_t0 = None
    # window_end is epoch float in this schema
    try:
        # approximate: count windows with window_end >= soak start epoch from file mtime-ish
        pass
    except Exception:
        pass
    counts = list(
        c.execute(
            "select reason, count(*) from windows where mac=? group by reason", (MAC,)
        )
    )
    n = c.execute("select count(*) from windows where mac=?", (MAC,)).fetchone()[0]
    latest = recent[0] if recent else None
    return {
        "device": dict(dev) if dev else None,
        "window_total": n,
        "reason_counts": {r[0]: r[1] for r in counts},
        "recent": [dict(r) for r in recent],
        "latest_end": None if not latest else latest["window_end"],
        "latest_reason": None if not latest else latest["reason"],
        "latest_pkts": None if not latest else latest["packet_count"],
        "latest_score": None if not latest else latest["score"],
    }


def main() -> None:
    open(OUT, "w").close()
    with open(LOG, "w") as log:
        log.write(f"laptop soak start T0={T0} duration={DURATION}s mac={MAC}\n")
    start = time.time()
    n = 0
    while time.time() - start < DURATION:
        n += 1
        try:
            ping_ok = "0% packet loss" in sh(f"ping -c 1 -W 1 {IP_HINT} || true")
            neigh = sh(f"ip neigh show {IP_HINT} || true").strip()
            tok = login()
            devs = api_devices(tok)
            api_lap = next(
                (
                    d
                    for d in devs
                    if (d.get("mac") or "").lower() == MAC
                    or d.get("ip") == IP_HINT
                ),
                None,
            )
            docker_has_laptop = any(
                d.get("ip") == IP_HINT
                and d.get("observation_context") == "docker_simulation"
                for d in devs
            )
            phys_only = [
                d
                for d in devs
                if d.get("observation_context") == "physical_observation"
            ]
            refresh_sqlite()
            sql = sqlite_stats()
            state = json.loads(
                sh(
                    "docker exec trustedge-lab-firewall python3 -c "
                    "\"import json;d=json.load(open('/var/lib/trustedge-host/physical-phase1-state.json'));"
                    "print(json.dumps([x for x in d['devices'] if (x.get('mac') or '').lower()=='84:2a:fd:92:ae:91'][0]))\""
                )
            )
            row = {
                "n": n,
                "iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "ping_ok": ping_ok,
                "neigh": neigh,
                "api": {
                    "ip": None if not api_lap else api_lap.get("ip"),
                    "mac": None if not api_lap else api_lap.get("mac"),
                    "tier": None if not api_lap else api_lap.get("tier"),
                    "trust": None
                    if not api_lap
                    else api_lap.get("trust_score", api_lap.get("trust")),
                    "stale": None if not api_lap else api_lap.get("stale"),
                    "nw": None if not api_lap else api_lap.get("normal_windows"),
                    "bw": None if not api_lap else api_lap.get("bad_windows"),
                    "ctx": None if not api_lap else api_lap.get("observation_context"),
                },
                "state": {
                    "stale": state.get("stale"),
                    "trust": state.get("trust"),
                    "tier": state.get("desired_tier"),
                    "nw": state.get("normal_windows"),
                    "bw": state.get("bad_windows"),
                    "nstreak": state.get("normal_streak"),
                    "astreak": state.get("anomaly_streak"),
                    "reason": state.get("last_window_reason"),
                    "ip": state.get("last_seen_ip"),
                },
                "sqlite": {
                    "window_total": sql["window_total"],
                    "reason_counts": sql["reason_counts"],
                    "latest_end": sql["latest_end"],
                    "latest_reason": sql["latest_reason"],
                    "latest_pkts": sql["latest_pkts"],
                    "latest_score": sql["latest_score"],
                    "stale": None if not sql["device"] else sql["device"].get("stale"),
                    "trust": None if not sql["device"] else sql["device"].get("trust"),
                    "tier": None
                    if not sql["device"]
                    else sql["device"].get("desired_tier"),
                },
                "isolation": {
                    "docker_has_laptop_ip": docker_has_laptop,
                    "physical_device_count": len(phys_only),
                },
                "live_file": sh(
                    "test -f /var/lib/trustedge/physical-enforcement.live && echo PRESENT || echo ABSENT"
                ).strip(),
            }
            with open(OUT, "a") as f:
                f.write(json.dumps(row) + "\n")
            with open(LOG, "a") as log:
                log.write(
                    f"s{n} {row['iso']} ping={ping_ok} stale={row['state']['stale']} "
                    f"trust={row['state']['trust']} tier={row['state']['tier']} "
                    f"nw={row['state']['nw']} bw={row['state']['bw']} "
                    f"win_total={row['sqlite']['window_total']} "
                    f"latest={row['sqlite']['latest_reason']}/{row['sqlite']['latest_pkts']}/"
                    f"{row['sqlite']['latest_score']} live={row['live_file']}\n"
                )
        except Exception as exc:
            with open(LOG, "a") as log:
                log.write(f"s{n} ERROR {exc}\n")
        time.sleep(INTERVAL)
    with open(LOG, "a") as log:
        log.write("DONE\n")


if __name__ == "__main__":
    main()
