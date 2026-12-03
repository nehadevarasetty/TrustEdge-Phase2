#!/usr/bin/env python3
"""Per-device trust progression snapshot (runs on Pi)."""
from __future__ import annotations

import json
import subprocess
import urllib.request

NAMES = {
    "172.20.0.10": "laptop",
    "172.20.0.11": "camera",
    "172.20.0.12": "thermo",
    "172.20.0.13": "phone",
    "172.20.0.14": "printer",
}


def admin_pass() -> str:
    return subprocess.check_output(
        ["docker", "exec", "trustedge-lab-firewall", "printenv", "TRUSTEDGE_ADMIN_PASSWORD"],
        text=True,
    ).strip()


def login() -> str:
    req = urllib.request.Request(
        "http://127.0.0.1:5001/p1/auth/login",
        data=json.dumps({"username": "admin", "password": admin_pass()}).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    return json.load(urllib.request.urlopen(req, timeout=10))["data"]["token"]


def get(path: str, tok: str):
    req = urllib.request.Request(
        f"http://127.0.0.1:5001{path}",
        headers={"Authorization": f"Bearer {tok}"},
    )
    return json.load(urllib.request.urlopen(req, timeout=20))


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


def classify_label(reason: str, score: str) -> str:
    if reason == "insufficient_packets":
        return "insufficient"
    if reason == "quarantined":
        return "quarantined"
    if reason == "ml":
        try:
            s = float(score)
        except Exception:
            return "ml?"
        if s < 0.5:
            return f"normal({s:.3f})"
        if s < 0.7:
            return f"mid({s:.3f})"
        return f"anom({s:.3f})"
    return reason or "?"


def tier_reason(d: dict) -> str:
    bits = []
    for k in (
        "tier_change_reason",
        "last_reason",
        "reason",
        "enforcement_state",
        "policy_tier",
    ):
        if d.get(k) not in (None, "", []):
            bits.append(f"{k}={d.get(k)}")
    trust = d.get("trust_score", d.get("trust"))
    streak = d.get("normal_streak", d.get("streak"))
    anom = d.get("anomaly_streak")
    tier = d.get("tier")
    if tier == "TRUSTED":
        bits.append(f"policy: trust>={0.75} and normal_streak policy (trust={trust}, streak={streak})")
    elif tier == "QUARANTINE":
        bits.append(f"policy: quarantine sticky until lift (trust={trust}, anom_streak={anom})")
    elif tier == "CAUTIOUS":
        bits.append(f"policy: enrolled non-Q; not yet TRUSTED (trust={trust}, streak={streak})")
    return "; ".join(bits) if bits else f"tier={tier}"


def main() -> None:
    tok = login()
    raw = get("/p1/devices", tok)
    devices = raw.get("data", raw)
    if isinstance(devices, dict):
        devices = devices.get("devices", [])

    # Also pull state JSON fields for streak accuracy
    state_rows = {}
    for line in psql(
        "SELECT ip, state->>'trust', state->>'streak', state->>'normal_streak', "
        "state->>'anomaly_streak', state->>'applied_tier', state->>'desired_tier', "
        "state->>'tier_change_reason', state->>'previous_tier' "
        "FROM devices WHERE ip LIKE '172.20.%' ORDER BY ip"
    ).splitlines():
        if not line.strip():
            continue
        p = line.split("|")
        state_rows[p[0]] = {
            "state_trust": p[1],
            "state_streak": p[2],
            "state_normal_streak": p[3],
            "state_anomaly_streak": p[4],
            "applied_tier": p[5],
            "desired_tier": p[6],
            "tier_change_reason": p[7],
            "previous_tier": p[8],
        }

    report = []
    for d in sorted(devices, key=lambda x: str(x.get("ip"))):
        ip = str(d.get("ip", ""))
        if not ip.startswith("172.20."):
            continue
        last = []
        for line in psql(
            "SELECT ts::text, detail->>'reason', coalesce(detail->>'score',''), "
            f"detail->>'packets' FROM feature_windows WHERE ip='{ip}' "
            "ORDER BY ts DESC LIMIT 10"
        ).splitlines():
            if not line.strip():
                continue
            ts, reason, score, pkts = line.split("|")
            last.append(
                {
                    "ts": ts,
                    "reason": reason,
                    "score": score,
                    "packets": pkts,
                    "label": classify_label(reason, score),
                }
            )
        last_chrono = list(reversed(last))
        st = state_rows.get(ip, {})
        entry = {
            "ip": ip,
            "name": d.get("name") or NAMES.get(ip),
            "trust": d.get("trust_score", d.get("trust")),
            "tier": d.get("tier"),
            "normal_windows": d.get("normal_windows"),
            "bad_windows": d.get("bad_windows"),
            "normal_streak": d.get("normal_streak", d.get("streak")),
            "anomaly_streak": d.get("anomaly_streak") or st.get("state_anomaly_streak"),
            "state": st,
            "tier_reason": tier_reason({**d, **st}),
            "last_ten_chrono": last_chrono,
        }
        report.append(entry)

    path = "/tmp/obs_trust_progress.json"
    with open(path, "w") as f:
        json.dump(report, f, indent=2)
    print(json.dumps(report, indent=2))
    print(f"\nWROTE {path}")


if __name__ == "__main__":
    main()
