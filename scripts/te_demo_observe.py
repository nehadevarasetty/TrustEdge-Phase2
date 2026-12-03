#!/usr/bin/env python3
"""Read-only observation of laptop physical windows for up to 20 minutes."""
from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path

MAC = "84:2a:fd:92:ae:91"
DB = "/var/lib/trustedge/physical-phase1.sqlite"
STATE = "/var/lib/trustedge/physical-phase1-state.json"
LOG = Path("/tmp/te_demo_observe.log")
DEADLINE = time.time() + 20 * 60
POLL = 30


def snap_device():
    st = json.loads(Path(STATE).read_text())
    d = next(x for x in st["devices"] if x["mac"] == MAC)
    return st, d


def recent_windows(since_id: int = 0):
    c = sqlite3.connect(f"file:{DB}?mode=ro", uri=True)
    c.row_factory = sqlite3.Row
    rows = list(
        c.execute(
            "SELECT id, window_start, window_end, state, reason, packet_count, score, export_epoch "
            "FROM windows WHERE mac=? AND id>? ORDER BY id ASC",
            (MAC, since_id),
        )
    )
    bv = c.execute(
        "SELECT COUNT(*) c FROM baseline_vectors WHERE mac=?", (MAC,)
    ).fetchone()["c"]
    return rows, bv


def main() -> None:
    st, d = snap_device()
    c = sqlite3.connect(f"file:{DB}?mode=ro", uri=True)
    max_id = c.execute(
        "SELECT COALESCE(MAX(id),0) FROM windows WHERE mac=?", (MAC,)
    ).fetchone()[0]
    start_line = (
        f"{time.strftime('%H:%M:%S')} START trust={d.get('trust')} tier={d.get('desired_tier')} "
        f"normal={d.get('normal_streak')} anomaly={d.get('anomaly_streak')} "
        f"bv={d.get('baseline_progress')} model={d.get('model_ready')} max_win_id={max_id} "
        f"status={st.get('evaluator_status')} enf={st.get('enforcement_available')}"
    )
    print(start_line, flush=True)
    LOG.write_text(start_line + "\n")
    last_id = int(max_id)
    while time.time() < DEADLINE:
        time.sleep(POLL)
        st, d = snap_device()
        rows, bv = recent_windows(last_id)
        for r in rows:
            ts = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r["window_start"]))
            line = (
                f"{time.strftime('%H:%M:%S')} WINDOW id={r['id']} start={ts} state={r['state']} "
                f"reason={r['reason']} pkts={r['packet_count']} score={r['score']} "
                f"epoch={r['export_epoch']}"
            )
            print(line, flush=True)
            with LOG.open("a") as fh:
                fh.write(line + "\n")
            last_id = max(last_id, int(r["id"]))
        line = (
            f"{time.strftime('%H:%M:%S')} SNAP trust={d.get('trust')} tier={d.get('desired_tier')} "
            f"normal={d.get('normal_streak')} anomaly={d.get('anomaly_streak')} "
            f"reason={d.get('last_window_reason')} bv={bv} "
            f"incomplete={d.get('incomplete_window_count')} "
            f"seq={st.get('sequence_watermark_health')} drops={st.get('queue_drop_counters')}"
        )
        print(line, flush=True)
        with LOG.open("a") as fh:
            fh.write(line + "\n")
        if d.get("desired_tier") == "TRUSTED":
            msg = (
                f"{time.strftime('%H:%M:%S')} REACHED_TRUSTED trust={d.get('trust')} "
                f"normal={d.get('normal_streak')}"
            )
            print(msg, flush=True)
            with LOG.open("a") as fh:
                fh.write(msg + "\n")
            break
        if int(d.get("normal_streak") or 0) >= 10:
            msg = (
                f"{time.strftime('%H:%M:%S')} STREAK_GE_10 trust={d.get('trust')} "
                f"tier={d.get('desired_tier')}"
            )
            print(msg, flush=True)
            with LOG.open("a") as fh:
                fh.write(msg + "\n")
            break
    st, d = snap_device()
    end = (
        f"{time.strftime('%H:%M:%S')} END trust={d.get('trust')} tier={d.get('desired_tier')} "
        f"normal={d.get('normal_streak')} anomaly={d.get('anomaly_streak')} last_id={last_id}"
    )
    print(end, flush=True)
    with LOG.open("a") as fh:
        fh.write(end + "\n")


if __name__ == "__main__":
    main()
