"""Find first/last quarantine transitions from windows when events rolled off."""
import json
import os
import shutil
import sqlite3
import sys

SRC = sys.argv[1] if len(sys.argv) > 1 else "/data/lab.sqlite"
DST = "/tmp/lab_ro2.sqlite"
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


def main():
    copy_db(SRC, DST)
    con = sqlite3.connect(DST)

    names = {}
    for ip, state in con.execute("select ip, state from devices"):
        names[ip] = json.loads(state).get("name")

    print("=== PER-DEVICE WINDOW TIER TRANSITIONS (retained windows only) ===")
    for ip in IPS:
        rows = con.execute(
            "select id, ts, detail from windows where ip=? order by id asc", (ip,)
        ).fetchall()
        print(f"\n--- {names.get(ip)} ({ip}) windows_retained={len(rows)} ---")
        if not rows:
            continue
        first = json.loads(rows[0][2])
        last = json.loads(rows[-1][2])
        print(
            "first_window",
            rows[0][1],
            "desired",
            first.get("desired_tier"),
            "trust",
            first.get("trust"),
            "score",
            first.get("score"),
            "reason",
            first.get("reason"),
        )
        print(
            "last_window",
            rows[-1][1],
            "desired",
            last.get("desired_tier"),
            "trust",
            last.get("trust"),
            "score",
            last.get("score"),
            "reason",
            last.get("reason"),
        )

        prev = None
        transitions = []
        first_q = None
        last_scored = None
        last_ml = None
        for i, ts, detail in rows:
            w = json.loads(detail)
            tier = w.get("desired_tier")
            if prev is not None and tier != prev:
                transitions.append((ts, prev, tier, w.get("trust"), w.get("score"), w.get("reason"), w.get("hard")))
            if tier == "QUARANTINE" and first_q is None:
                first_q = (ts, w)
            if w.get("score") is not None:
                last_scored = (ts, w)
            if w.get("reason") == "ml":
                last_ml = (ts, w)
            prev = tier

        print("tier_transitions_in_retained_windows:")
        if not transitions:
            print("  (none — single tier throughout retained history)")
        for t in transitions:
            print(
                f"  {t[0]} {t[1]}->{t[2]} trust={t[3]} score={t[4]} hard={t[6]} reason={t[5]}"
            )

        if first_q:
            w = first_q[1]
            print(
                "first_QUARANTINE_window_in_retention",
                first_q[0],
                "trust",
                w.get("trust"),
                "score",
                w.get("score"),
                "hard",
                w.get("hard"),
                "reason",
                w.get("reason"),
            )
        if last_ml:
            w = last_ml[1]
            print(
                "last_ml_window",
                last_ml[0],
                "trust",
                w.get("trust"),
                "score",
                w.get("score"),
                "desired",
                w.get("desired_tier"),
            )
        if last_scored:
            w = last_scored[1]
            print(
                "last_scored_window",
                last_scored[0],
                "trust",
                w.get("trust"),
                "score",
                w.get("score"),
                "desired",
                w.get("desired_tier"),
                "reason",
                w.get("reason"),
            )

        # For devices already Q at start of retention: show earliest retained + last non-quarantined reason if any
        non_q = [
            (ts, json.loads(d))
            for _, ts, d in rows
            if json.loads(d).get("desired_tier") != "QUARANTINE"
        ]
        if non_q:
            ts, w = non_q[-1]
            print(
                "last_non_QUARANTINE_window",
                ts,
                "desired",
                w.get("desired_tier"),
                "trust",
                w.get("trust"),
                "score",
                w.get("score"),
                "reason",
                w.get("reason"),
            )
        else:
            print("all_retained_windows_already_QUARANTINE")

        # High-score streak immediately before first Q in retention (if transition visible)
        q_trans = [t for t in transitions if t[2] == "QUARANTINE"]
        if q_trans:
            qts = q_trans[-1][0]
            before = [
                (ts, json.loads(d))
                for _, ts, d in rows
                if ts <= qts
            ][-8:]
            print("pre_Q_windows:")
            for ts, w in before:
                print(
                    f"  {ts} score={w.get('score')} trust={w.get('trust')} desired={w.get('desired_tier')} hard={w.get('hard')} reason={w.get('reason')} pkts={w.get('packets')}"
                )

    # Hard-rule windows anywhere in retention
    print("\n=== HARD-RULE WINDOWS IN RETENTION ===")
    hard_rows = con.execute(
        "select ip, ts, detail from windows order by id desc limit 3000"
    ).fetchall()
    hard_n = 0
    for ip, ts, detail in hard_rows:
        w = json.loads(detail)
        if w.get("hard"):
            hard_n += 1
            if hard_n <= 20:
                print(ip, ts, "trust", w.get("trust"), "score", w.get("score"), "reason", w.get("reason"), "desired", w.get("desired_tier"))
    print("hard_windows_in_last_3000_rows_scanned", hard_n)

    # Score distribution for last ml windows before quarantine freeze
    print("\n=== LAST 5 ML WINDOWS BEFORE quarantined-reason STREAK ===")
    for ip in IPS:
        rows = con.execute(
            "select ts, detail from windows where ip=? order by id desc limit 500", (ip,)
        ).fetchall()
        ml = []
        for ts, detail in rows:
            w = json.loads(detail)
            if w.get("reason") == "ml":
                ml.append((ts, w))
            if len(ml) >= 5:
                break
        print(f"--- {names.get(ip)} ---")
        for ts, w in reversed(ml):
            print(
                f"  {ts} score={w.get('score')} trust={w.get('trust')} desired={w.get('desired_tier')} hard={w.get('hard')} pkts={w.get('packets')}"
            )

    # Baseline sample validity
    print("\n=== BASELINE / MODEL VALIDITY CHECK ===")
    for ip, state in con.execute("select ip, state from devices order by ip"):
        d = json.loads(state)
        bl = d.get("baseline") or []
        mi = d.get("model_info") or {}
        payload = con.execute("select payload from models where ip=?", (ip,)).fetchone()
        ok_bl = isinstance(bl, list) and len(bl) == 50
        # baseline feature dict non-empty
        nonempty = 0
        if ok_bl:
            for item in bl[:3]:
                if isinstance(item, dict) and item:
                    nonempty += 1
                elif isinstance(item, list) and item:
                    nonempty += 1
        print(
            ip,
            d.get("name"),
            "gen",
            d.get("generation"),
            "baseline_n",
            len(bl) if isinstance(bl, list) else bl,
            "baseline_ok",
            ok_bl,
            "sample_nonempty",
            nonempty,
            "IF",
            bool(mi.get("isolation_forest")),
            "AE",
            bool(mi.get("autoencoder")),
            "model_blob",
            0 if not payload else len(payload[0]),
            "origin",
            mi.get("origin"),
        )


if __name__ == "__main__":
    main()
