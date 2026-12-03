"""Read-only quarantine forensics against a copied lab.sqlite (no writes to volume)."""
import json
import os
import shutil
import sqlite3
import sys
from collections import defaultdict

SRC = sys.argv[1] if len(sys.argv) > 1 else "/data/lab.sqlite"
DST = "/tmp/lab_ro.sqlite"
IPS = [
    "172.20.0.10",
    "172.20.0.11",
    "172.20.0.12",
    "172.20.0.13",
    "172.20.0.14",
]


def copy_db(src, dst):
    shutil.copy2(src, dst)
    for ext in ("-wal", "-shm"):
        p = src + ext
        if os.path.exists(p):
            shutil.copy2(p, dst + ext)


def avg(xs):
    return round(sum(xs) / len(xs), 4) if xs else None


def main():
    copy_db(SRC, DST)
    con = sqlite3.connect(DST)

    devices = {}
    print("=== DEVICE SNAPSHOT ===")
    for ip, state in con.execute("select ip, state from devices order by ip"):
        d = json.loads(state)
        devices[ip] = d
        mi = d.get("model_info") or {}
        bl = d.get("baseline") or []
        print(
            json.dumps(
                {
                    "ip": ip,
                    "name": d.get("name"),
                    "desired_tier": d.get("desired_tier"),
                    "applied_tier": d.get("applied_tier"),
                    "trust": d.get("trust"),
                    "anomaly_streak": d.get("anomaly_streak"),
                    "normal_streak": d.get("normal_streak"),
                    "streak": d.get("streak"),
                    "candidate": d.get("candidate"),
                    "learning": d.get("learning"),
                    "generation": d.get("generation"),
                    "baseline_n": len(bl) if isinstance(bl, list) else bl,
                    "detection_windows": d.get("detection_windows"),
                    "IF": bool(mi.get("isolation_forest")),
                    "AE": bool(mi.get("autoencoder")),
                    "ae_threshold": mi.get("ae_threshold"),
                    "origin": mi.get("origin"),
                    "learning_started_at": d.get("learning_started_at"),
                    "learning_completed_at": d.get("learning_completed_at"),
                }
            )
        )

    print("\n=== METADATA ===")
    for k, v in con.execute("select key, value from metadata"):
        if any(x in k.lower() for x in ("password", "secret", "token", "hash")):
            continue
        print(k, "=", v)

    print("\n=== MODELS TABLE ===")
    for ip, payload in con.execute("select ip, payload from models order by ip"):
        print(ip, "bytes", 0 if payload is None else len(payload))

    rows = con.execute("select id, ts, detail from events order by id asc").fetchall()
    print("\n=== EVENT TIME RANGE ===")
    print("total_events", len(rows))
    if rows:
        print("first_event", rows[0][0], rows[0][1])
        print("last_event", rows[-1][0], rows[-1][1])
    wfirst = con.execute("select id, ts from windows order by id asc limit 1").fetchone()
    wlast = con.execute("select id, ts from windows order by id desc limit 1").fetchone()
    print("first_window", wfirst)
    print("last_window", wlast)

    tier_events = []
    for i, ts, detail in rows:
        try:
            det = json.loads(detail)
        except Exception:
            continue
        if det.get("action") in (
            "tier_changed",
            "quarantine_release_requested",
            "rebaseline",
            "baseline_learning_complete",
            "enforcement_failed",
            "detection_failed",
        ):
            tier_events.append((i, ts, det))

    print("\n=== TIER / RELEASE / FAILURE EVENTS (chrono) ===")
    for i, ts, det in tier_events:
        act = det.get("action")
        ip = det.get("ip")
        if act == "tier_changed":
            print(
                f"{i}\t{ts}\t{act}\t{ip}\t{det.get('previous')}->{det.get('tier')}\ttrust={det.get('trust')}\treason={det.get('reason')}"
            )
        else:
            bits = {
                k: det.get(k)
                for k in ("reason", "error", "generation", "tier", "previous")
                if det.get(k) is not None
            }
            print(f"{i}\t{ts}\t{act}\t{ip}\t{bits}")

    print("\n=== QUARANTINE ENTRIES ===")
    last_q = {}
    counts = defaultdict(int)
    for i, ts, det in tier_events:
        if det.get("action") == "tier_changed" and det.get("tier") == "QUARANTINE":
            counts[det.get("ip")] += 1
            last_q[det.get("ip")] = (i, ts, det)
            print(
                "Q_ENTRY",
                ts,
                det.get("ip"),
                "from",
                det.get("previous"),
                "trust",
                det.get("trust"),
                "id",
                i,
            )
    print("counts", dict(counts))

    print("\n=== LAST ENTRY INTO QUARANTINE PER DEVICE ===")
    for ip in IPS:
        d = devices.get(ip, {})
        if ip in last_q:
            i, ts, det = last_q[ip]
            print(
                ip,
                d.get("name"),
                "LAST_Q_AT",
                ts,
                "id",
                i,
                "from",
                det.get("previous"),
                "trust_at_event",
                det.get("trust"),
                "now_trust",
                d.get("trust"),
                "now_anom",
                d.get("anomaly_streak"),
                "now_norm",
                d.get("normal_streak"),
            )
        else:
            print(ip, d.get("name"), "NO tier_changed->QUARANTINE in retained events")

    print("\n=== LAST 12 WINDOWS PER DEVICE (newest first) ===")
    for ip in IPS:
        d = devices[ip]
        print(f"--- {d.get('name')} ({ip}) ---")
        wrows = con.execute(
            "select id, ts, detail from windows where ip=? order by id desc limit 12",
            (ip,),
        ).fetchall()
        for i, ts, detail in wrows:
            w = json.loads(detail)
            print(
                f"  {ts} id={i} trust={w.get('trust')} score={w.get('score')} hard={w.get('hard')} "
                f"reason={w.get('reason')} desired={w.get('desired_tier')} applied={w.get('applied_tier')} "
                f"ae_sup={w.get('ae_suppressed')} pkts={w.get('packets')} proto={w.get('proto')}"
            )

    print("\n=== WINDOW STATS LAST 40 PER DEVICE ===")
    for ip in IPS:
        wrows = con.execute(
            "select detail from windows where ip=? order by id desc limit 40", (ip,)
        ).fetchall()
        scores, trusts = [], []
        hard_n = 0
        reasons = defaultdict(int)
        tiers = defaultdict(int)
        for (detail,) in wrows:
            w = json.loads(detail)
            if w.get("score") is not None:
                scores.append(float(w["score"]))
            if w.get("trust") is not None:
                trusts.append(float(w["trust"]))
            if w.get("hard"):
                hard_n += 1
            reasons[str(w.get("reason"))] += 1
            tiers[str(w.get("desired_tier"))] += 1
        print(
            ip,
            devices[ip].get("name"),
            "n",
            len(wrows),
            "score_avg",
            avg(scores),
            "score_min",
            round(min(scores), 4) if scores else None,
            "score_max",
            round(max(scores), 4) if scores else None,
            "trust_newest",
            trusts[0] if trusts else None,
            "trust_oldest_in40",
            trusts[-1] if trusts else None,
            "hard_n",
            hard_n,
            "reasons",
            dict(reasons),
            "desired_tiers",
            dict(tiers),
        )

    print("\n=== WINDOWS AROUND LAST QUARANTINE (±20 min before, +2 min after) ===")
    for ip in IPS:
        if ip not in last_q:
            continue
        _, qts, det = last_q[ip]
        print(
            f"--- {devices[ip].get('name')} Q at {qts} event_trust={det.get('trust')} ---"
        )
        wrows = con.execute(
            "select id, ts, detail from windows where ip=? "
            "and ts >= datetime(?, '-20 minutes') and ts <= datetime(?, '+2 minutes') "
            "order by id",
            (ip, qts, qts),
        ).fetchall()
        if not wrows:
            wrows = list(
                reversed(
                    con.execute(
                        "select id, ts, detail from windows where ip=? and ts <= ? "
                        "order by id desc limit 10",
                        (ip, qts),
                    ).fetchall()
                )
            )
        for i, ts, detail in wrows:
            w = json.loads(detail)
            marker = " <<" if ts == qts or (w.get("desired_tier") == "QUARANTINE" and ts <= qts) else ""
            print(
                f"  {ts} trust={w.get('trust')} score={w.get('score')} hard={w.get('hard')} "
                f"reason={w.get('reason')} desired={w.get('desired_tier')} pkts={w.get('packets')}{marker}"
            )

    # Streak reconstruction near last Q: look at consecutive high scores before Q
    print("\n=== PRE-QUARANTINE STREAK EVIDENCE (last 8 windows before Q ts) ===")
    for ip in IPS:
        if ip not in last_q:
            continue
        _, qts, _ = last_q[ip]
        wrows = list(
            reversed(
                con.execute(
                    "select ts, detail from windows where ip=? and ts <= ? order by id desc limit 8",
                    (ip, qts),
                ).fetchall()
            )
        )
        print(f"--- {devices[ip].get('name')} ---")
        for ts, detail in wrows:
            w = json.loads(detail)
            print(
                f"  {ts} score={w.get('score')} trust={w.get('trust')} hard={w.get('hard')} "
                f"desired={w.get('desired_tier')} reason={w.get('reason')}"
            )


if __name__ == "__main__":
    main()
