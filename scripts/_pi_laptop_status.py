#!/usr/bin/env python3
import json
import sqlite3
import sys
from pathlib import Path

mac = "84:2a:fd:92:ae:91"
db = sys.argv[1] if len(sys.argv) > 1 else "/var/lib/trustedge/physical-phase1.sqlite"
state_path = sys.argv[2] if len(sys.argv) > 2 else "/var/lib/trustedge/physical-phase1-state.json"
c = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
print("models:")
for r in c.execute("select mac, sklearn_version, updated_at, length(blob) from models"):
    print(r)
print("devices:")
for r in c.execute(
    "select mac, lifecycle, baseline_count, learning, model_ready, trust, desired_tier, last_window_reason from devices"
):
    print(r)
print("84 recent windows:")
for r in c.execute(
    "select id,state,packet_count,reason,score,window_start from windows where mac=? order by window_start desc limit 16",
    (mac,),
):
    print(r)
print(
    "COMPLETE",
    c.execute("select count(*) from windows where mac=? and state=?", (mac, "COMPLETE")).fetchone()[0],
)
print(
    "bv",
    c.execute("select count(*) from baseline_vectors where mac=?", (mac,)).fetchone()[0],
)
print(
    "b0 bv",
    c.execute(
        "select count(*) from baseline_vectors where mac=?", ("b0:95:75:88:dd:2d",)
    ).fetchone()[0],
)
st = json.loads(Path(state_path).read_text())
print("evaluator", st.get("evaluator_status"), "epoch", st.get("export_epoch"))
print("drops", st.get("queue_drop_counters"), "ipc", st.get("ipc_failure_counters"))
print("seq", st.get("sequence_watermark_health"))
print("sklearn", st.get("sklearn_version"))
for d in st["devices"]:
    if d["mac"] == mac:
        print("laptop_state", json.dumps(d, sort_keys=True))
