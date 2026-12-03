#!/usr/bin/env python3
"""Follow-up: parse window details, compare backup model hashes, current API state."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import subprocess
import tempfile
import urllib.request
from pathlib import Path

BASE = "http://127.0.0.1:8080/p1"
BACKUP = Path("/home/pi/trustedge-backups/recovery-20261108T132113Z")
IPS = [
    ("172.20.0.10", "Studio laptop"),
    ("172.20.0.11", "Living room camera"),
    ("172.20.0.12", "Hallway thermostat"),
    ("172.20.0.13", "Guest phone"),
    ("172.20.0.14", "Office printer"),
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
    tok = http(
        "POST",
        "/auth/login",
        body={"username": "operator", "password": env_password()},
    )["data"]["token"]
    print("==== API devices ====")
    for ip, name in IPS:
        d = http("GET", f"/devices/{ip}", token=tok)["data"]
        print(
            ip,
            name,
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
        rows = http("GET", f"/devices/{ip}/history?n=12", token=tok).get("data") or []
        ml = [r for r in rows if r.get("reason") == "ml"]
        for r in ml[-6:]:
            print(
                "  ",
                r.get("ts"),
                "anomaly",
                r.get("anomaly"),
                "trust",
                r.get("trust"),
                "pkts",
                r.get("packets"),
                "ae_sup",
                r.get("ae_suppressed"),
            )

    # Consistent sqlite copy via docker
    tmp = Path(tempfile.mkdtemp(prefix="te-diag2-"))
    subprocess.check_call(
        [
            "docker",
            "run",
            "--rm",
            "-v",
            "lab_lab-db:/data",
            "-v",
            f"{tmp}:/out",
            "alpine:3.20",
            "sh",
            "-c",
            "apk add --no-cache sqlite >/dev/null && "
            "sqlite3 /data/lab.sqlite \".backup '/out/live.sqlite'\"",
        ],
        stdout=subprocess.DEVNULL,
    )
    con = sqlite3.connect(str(tmp / "live.sqlite"))
    print("\n==== model sha live vs backup export ====")
    for ip, _ in IPS:
        live = con.execute("select payload from models where ip=?", (ip,)).fetchone()[0]
        live_h = hashlib.sha256(live).hexdigest()
        bak = BACKUP / "models" / f"{ip}.pkl"
        if bak.exists():
            bh = hashlib.sha256(bak.read_bytes()).hexdigest()
            print(ip, "live", live_h, "backup", bh, "identical", live_h == bh)
        else:
            print(ip, "live", live_h, "backup_missing", bak)

    print("\n==== laptop recent window details ====")
    rows = con.execute(
        "select ts, detail from windows where ip=? order by id desc limit 20",
        ("172.20.0.10",),
    ).fetchall()
    for ts, detail in reversed(rows):
        d = json.loads(detail)
        print(
            ts,
            {
                k: d.get(k)
                for k in (
                    "reason",
                    "score",
                    "trust",
                    "packets",
                    "desired_tier",
                    "ae_suppressed",
                    "hard",
                )
            },
        )

    # Device state model_info + rolling len
    state = json.loads(
        con.execute("select state from devices where ip=?", ("172.20.0.10",)).fetchone()[0]
    )
    print(
        "\nlaptop_state_summary",
        {
            "trust": state.get("trust"),
            "desired_tier": state.get("desired_tier"),
            "anomaly_streak": state.get("anomaly_streak"),
            "normal_streak": state.get("normal_streak"),
            "model_info": state.get("model_info"),
            "baseline_n": len(state.get("baseline") or []),
            "rolling_n": len(state.get("rolling") or []),
            "detection_windows": state.get("detection_windows"),
        },
    )

    # Auth/session smoke
    me = http("GET", "/auth/session", token=tok)
    print("\nsession", me.get("status"), (me.get("data") or {}).get("username"), (me.get("data") or {}).get("role"))


if __name__ == "__main__":
    main()
