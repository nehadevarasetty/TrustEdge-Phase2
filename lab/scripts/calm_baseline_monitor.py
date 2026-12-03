#!/usr/bin/env python3
"""Calm post-lift baseline monitor for physical Windows laptop. Read-only."""
from __future__ import annotations

import json
import sqlite3
import subprocess
import time
import urllib.request
from datetime import datetime, timezone

MAC = "84:2a:fd:92:ae:91"
IP = "192.168.10.79"
DURATION = 1200
INTERVAL = 60

NOISE, ANOM = 0.50, 0.70
EXCL = {
    "insufficient_packets", "quarantined", "learning", "infrastructure_exempt",
    "relearn_baseline", "manual_lift", "invalid_packet", "watermark_incomplete",
    "sequence_gap", "epoch_change", "exporter_restart", "phase1_queue_full",
    "phase1_queue_overflow", "socket_send_failed", "ipc_disconnect",
    "loss_channel_overflow", "release_pin_mismatch",
}
HARD = {"SYN_FLOOD", "VOLUME_ANOMALY", "PORT_SCAN", "VPN_TUNNEL_DETECTED"}


def classify(reason, score, state):
    if state and str(state).upper() == "INCOMPLETE":
        return None
    r = str(reason or "").strip()
    if r in EXCL:
        return None
    if r in HARD or r.startswith("VPN_TUNNEL_DETECTED"):
        return "bad"
    if score is None:
        return None
    v = float(score)
    if v >= ANOM:
        return "bad"
    if v < NOISE:
        return "normal"
    return None


def tok(admin: str) -> str:
    req = urllib.request.Request(
        "http://127.0.0.1:5001/p1/auth/login",
        data=json.dumps({"username": "admin", "password": admin}).encode(),
        headers={"Content-Type": "application/json"},
    )
    return json.load(urllib.request.urlopen(req, timeout=15))["data"]["token"]


def snap_sqlite():
    subprocess.check_call(
        [
            "docker", "run", "--rm",
            "-v", "/var/lib/trustedge:/v:ro",
            "-v", "/tmp:/out",
            "alpine", "sh", "-c",
            "cp /v/physical-phase1.sqlite /out/phys_calm.sqlite; "
            "cp /v/physical-phase1.sqlite-wal /out/phys_calm.sqlite-wal 2>/dev/null || true; "
            "cp /v/physical-phase1.sqlite-shm /out/phys_calm.sqlite-shm 2>/dev/null || true; "
            "chmod 644 /out/phys_calm.sqlite* 2>/dev/null || true",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    c = sqlite3.connect("/tmp/phys_calm.sqlite")
    c.row_factory = sqlite3.Row
    dev = dict(c.execute("select * from devices where mac=?", (MAC,)).fetchone())
    wins = [
        dict(r)
        for r in c.execute(
            "select id,window_start,window_end,state,reason,packet_count,score "
            "from windows where mac=? order by id",
            (MAC,),
        )
    ]
    return dev, wins


def main() -> None:
    admin = subprocess.check_output(
        ["docker", "exec", "trustedge-lab-firewall", "printenv", "TRUSTEDGE_ADMIN_PASSWORD"],
        text=True,
    ).strip()
    t0 = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    open("/tmp/calm_baseline_t0.txt", "w").write(t0)
    try:
        start_max = int(open("/tmp/calm_start_winid.txt").read().strip())
    except OSError:
        start_max = None
    dev0, wins0 = snap_sqlite()
    if start_max is None:
        start_max = wins0[-1]["id"] if wins0 else 0
        open("/tmp/calm_start_winid.txt", "w").write(str(start_max))
    print(
        f"calm start T0={t0} duration={DURATION}s start_max_id={start_max} "
        f"tier={dev0['desired_tier']} trust={dev0['trust']} ns={dev0['normal_streak']}",
        flush=True,
    )
    open("/tmp/calm_baseline.log", "w").write("")
    open("/tmp/calm_baseline_samples.jsonl", "w").write("")

    token = tok(admin)
    t_end = time.time() + DURATION
    n = 0
    while time.time() < t_end:
        n += 1
        iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        ping_ok = (
            subprocess.call(
                ["ping", "-c", "1", "-W", "1", IP],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            == 0
        )
        api = None
        try:
            req = urllib.request.Request(
                "http://127.0.0.1:5001/p1/devices",
                headers={"Authorization": "Bearer " + token},
            )
            data = json.load(urllib.request.urlopen(req, timeout=15))
            if data.get("status") == "error":
                token = tok(admin)
                req = urllib.request.Request(
                    "http://127.0.0.1:5001/p1/devices",
                    headers={"Authorization": "Bearer " + token},
                )
                data = json.load(urllib.request.urlopen(req, timeout=15))
            devs = data.get("data", data)
            if isinstance(devs, dict):
                devs = devs.get("devices", [])
            api = next((x for x in devs if (x.get("mac") or "").lower() == MAC), None)
        except Exception as exc:  # noqa: BLE001
            api = {"error": str(exc)}
            try:
                token = tok(admin)
            except Exception:
                pass
        live = "ABSENT"
        try:
            subprocess.check_output(
                ["docker", "exec", "trustedge-lab-firewall", "printenv", "TRUSTEDGE_LIVE"],
                stderr=subprocess.DEVNULL,
            )
            live = "SET"
        except Exception:
            live = "ABSENT"
        dev, wins = snap_sqlite()
        new = [w for w in wins if w["id"] > start_max]
        latest = new[-1] if new else (wins[-1] if wins else None)
        kind = (
            classify(latest["reason"], latest["score"], latest["state"]) if latest else None
        )
        a = (
            None
            if not api or "error" in api
            else {
                "tier": api.get("tier"),
                "trust": api.get("trust_score", api.get("trust")),
                "nw": api.get("normal_windows"),
                "bw": api.get("bad_windows"),
                "ns": api.get("normal_streak"),
                "as": api.get("anomaly_streak"),
                "stale": api.get("stale"),
            }
        )
        row = {
            "n": n,
            "iso": iso,
            "ping_ok": ping_ok,
            "live": live,
            "api": a,
            "sqlite": {
                "tier": dev.get("desired_tier"),
                "trust": dev.get("trust"),
                "ns": dev.get("normal_streak"),
                "as": dev.get("anomaly_streak"),
                "reason": dev.get("last_window_reason"),
            },
            "new_windows": len(new),
            "latest": None
            if not latest
            else {
                "id": latest["id"],
                "pkts": latest["packet_count"],
                "score": latest["score"],
                "reason": latest["reason"],
                "state": latest["state"],
                "class": kind,
            },
        }
        with open("/tmp/calm_baseline_samples.jsonl", "a") as f:
            f.write(json.dumps(row) + "\n")
        line = (
            f"s{n} {iso} ping={ping_ok} tier={(a or {}).get('tier')} "
            f"trust={(a or {}).get('trust')} ns={(a or {}).get('ns')} "
            f"as={(a or {}).get('as')} nw={(a or {}).get('nw')} "
            f"bw={(a or {}).get('bw')} new={len(new)} "
            f"latest={kind}/{None if not latest else latest['packet_count']}/"
            f"{None if not latest else latest['score']} live={live}"
        )
        print(line, flush=True)
        open("/tmp/calm_baseline.log", "a").write(line + "\n")
        time.sleep(INTERVAL)

    dev, wins = snap_sqlite()
    new = [w for w in wins if w["id"] > start_max]
    out = {
        "t0": t0,
        "start_max_id": start_max,
        "new_windows": [
            {**w, "class": classify(w["reason"], w["score"], w["state"])} for w in new
        ],
        "final": {
            "tier": dev.get("desired_tier"),
            "trust": dev.get("trust"),
            "ns": dev.get("normal_streak"),
            "as": dev.get("anomaly_streak"),
            "nw_reason": None,
        },
    }
    open("/tmp/calm_baseline_final.json", "w").write(json.dumps(out, indent=2))
    print("DONE", "new", len(new), "final", out["final"], flush=True)
    for w in out["new_windows"]:
        print(
            w["id"],
            w["state"],
            w["reason"],
            w["packet_count"],
            w["score"],
            w["class"],
            flush=True,
        )


if __name__ == "__main__":
    main()
