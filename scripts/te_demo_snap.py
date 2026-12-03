#!/usr/bin/env python3
"""One-shot read-only snap for live demonstration."""
import json
import sqlite3
import subprocess
import time
from pathlib import Path

MAC = "84:2a:fd:92:ae:91"
st = json.loads(Path("/var/lib/trustedge/physical-phase1-state.json").read_text())
d = next(x for x in st["devices"] if x["mac"] == MAC)
c = sqlite3.connect("file:/var/lib/trustedge/physical-phase1.sqlite?mode=ro", uri=True)
rows = list(
    c.execute(
        "select id,state,reason,packet_count,score,window_start from windows "
        "where mac=? order by id desc limit 8",
        (MAC,),
    )
)
bv = c.execute(
    "select count(*) from baseline_vectors where mac=?", (MAC,)
).fetchone()[0]
print(
    "SNAP",
    time.strftime("%H:%M:%S"),
    "trust",
    d.get("trust"),
    "tier",
    d.get("desired_tier"),
    "normal",
    d.get("normal_streak"),
    "anomaly",
    d.get("anomaly_streak"),
    "reason",
    d.get("last_window_reason"),
    "bv",
    bv,
    "incomplete",
    d.get("incomplete_window_count"),
    "seq",
    st.get("sequence_watermark_health"),
    "enf",
    st.get("enforcement_available"),
    "status",
    st.get("evaluator_status"),
)
for r in rows:
    print(
        "WIN",
        r[0],
        r[1],
        r[2],
        "pkts",
        r[3],
        "score",
        r[4],
        time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r[5])),
    )
try:
    out = subprocess.check_output(["ip", "neigh", "show"], text=True)
except Exception:
    out = ""
hits = [
    ln
    for ln in out.splitlines()
    if "84:2a:fd:92:ae:91" in ln or "192.168.10.79" in ln
]
print("LAPTOP_NEIGH", "; ".join(hits) if hits else "ABSENT")
other = [
    ln
    for ln in out.splitlines()
    if "b0:95:75:88:dd:2d" in ln or "192.168.10.120" in ln
]
print("OTHER_NEIGH", "; ".join(other[:2]) if other else "none")
