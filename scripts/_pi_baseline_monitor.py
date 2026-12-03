#!/usr/bin/env python3
"""Poll laptop physical baseline until 50 windows + model or deadline."""
from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path

MAC = "84:2a:fd:92:ae:91"
DB = "/var/lib/trustedge/physical-phase1.sqlite"
STATE = "/var/lib/trustedge/physical-phase1-state.json"
LOG = Path("/tmp/laptop-baseline-monitor.log")
DEADLINE = time.time() + 55 * 60


def snap() -> str:
    c = sqlite3.connect(f"file:{DB}?mode=ro", uri=True)
    bv = c.execute("select count(*) from baseline_vectors where mac=?", (MAC,)).fetchone()[0]
    comp = c.execute(
        "select count(*) from windows where mac=? and state=?", (MAC, "COMPLETE")
    ).fetchone()[0]
    inc = c.execute(
        "select reason, count(*) from windows where mac=? and state=? group by 1",
        (MAC, "INCOMPLETE"),
    ).fetchall()
    st = json.loads(Path(STATE).read_text())
    d = next(x for x in st["devices"] if x["mac"] == MAC)
    return (
        f"{time.strftime('%H:%M:%S')} prog={d.get('baseline_progress')}/50 "
        f"bv={bv} complete={comp} lifecycle={d.get('lifecycle')} "
        f"reason={d.get('last_window_reason')} model={d.get('model_ready')} "
        f"trust={d.get('trust')} tier={d.get('desired_tier')} "
        f"status={st.get('evaluator_status')} drops={st.get('queue_drop_counters')} "
        f"incomplete={inc}"
    )


def main() -> None:
    with LOG.open("a", encoding="utf-8") as fh:
        while time.time() < DEADLINE:
            line = snap()
            fh.write(line + "\n")
            fh.flush()
            print(line, flush=True)
            st = json.loads(Path(STATE).read_text())
            d = next(x for x in st["devices"] if x["mac"] == MAC)
            prog = int(d.get("baseline_progress") or 0)
            if prog >= 50 and d.get("model_ready"):
                fh.write("DONE_TRAINED\n")
                print("DONE_TRAINED", flush=True)
                return
            if prog >= 50:
                fh.write("DONE_BASELINE\n")
                print("DONE_BASELINE", flush=True)
            time.sleep(60)
        fh.write("MONITOR_EXIT\n")
        print("MONITOR_EXIT", flush=True)


if __name__ == "__main__":
    main()
