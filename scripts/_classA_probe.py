#!/usr/bin/env python3
"""Read-only Class A physical DB/state probe. Run on Pi as trustedge-readable paths."""
from __future__ import annotations

import json
import sqlite3
import sys
import time
from pathlib import Path

MAC = "84:2a:fd:92:ae:91"
OTHER = "b0:95:75:88:dd:2d"
DB = "/var/lib/trustedge/physical-phase1.sqlite"
STATE = "/var/lib/trustedge/physical-phase1-state.json"

c = sqlite3.connect(f"file:{DB}?mode=ro", uri=True)
c.row_factory = sqlite3.Row
rows = list(
    c.execute(
        "SELECT id, mac, window_start, window_end, export_epoch "
        "FROM baseline_vectors WHERE mac=? ORDER BY window_start",
        (MAC,),
    )
)
print("BV_COUNT", len(rows))
overlaps = 0
pkt_lt5 = unmatched = bad = 0
states: dict[str, int] = {}
for i, r in enumerate(rows):
    if i and r["window_start"] < rows[i - 1]["window_end"] - 1e-6:
        overlaps += 1
    w = c.execute(
        "SELECT state, reason, packet_count, score FROM windows "
        "WHERE mac=? AND window_start=? AND export_epoch=?",
        (MAC, r["window_start"], r["export_epoch"]),
    ).fetchone()
    if not w:
        unmatched += 1
        continue
    key = f"{w['state']}/{w['reason']}"
    states[key] = states.get(key, 0) + 1
    if w["packet_count"] < 5:
        pkt_lt5 += 1
    if w["state"] != "COMPLETE":
        bad += 1
print("OVERLAPS", overlaps)
print("UNMATCHED", unmatched, "PKT_LT5", pkt_lt5, "NON_COMPLETE", bad)
print("JOIN_STATES", states)
print("DURS", sorted({round(r["window_end"] - r["window_start"], 3) for r in rows}))
print("EPOCHS", sorted({r["export_epoch"] for r in rows}))
if rows:
    print(
        "FIRST",
        time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(rows[0]["window_start"])),
    )
    print(
        "LAST",
        time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(rows[-1]["window_start"])),
    )
print("PRIOR4")
for r in c.execute(
    "SELECT id, mac, packet_count, window_start FROM windows "
    "WHERE mac=? AND state=? ORDER BY window_start LIMIT 4",
    (OTHER, "COMPLETE"),
):
    hit = c.execute(
        "SELECT COUNT(*) c FROM baseline_vectors WHERE mac=? AND window_start=?",
        (MAC, r["window_start"]),
    ).fetchone()["c"]
    print(
        " ",
        dict(r),
        time.strftime("%H:%M:%S", time.localtime(r["window_start"])),
        "in_laptop_bv",
        hit,
    )
print("MODELS")
for r in c.execute(
    "SELECT mac, sklearn_version, updated_at, length(blob) n FROM models"
):
    print(" ", dict(r))
dev = c.execute(
    "SELECT mac, last_ip, lifecycle, baseline_count, learning, model_ready, "
    "trust, desired_tier, anomaly_streak, normal_streak, last_window_reason, "
    "enforcement_available FROM devices WHERE mac=?",
    (MAC,),
).fetchone()
print("DEVICE", dict(dev) if dev else None)
rec = c.execute(
    "SELECT blob, sklearn_version, updated_at FROM models WHERE mac=?", (MAC,)
).fetchone()
sys.path.insert(0, "/opt/trustedge-phase1-integration")
from physical_phase1.model_compat import ModelCompatError, load_validated_physical_bundle
from physical_phase1.pin import ReleasePin
import sklearn

print("SKLEARN_RUNTIME", sklearn.__version__)
if rec:
    pin = ReleasePin("/opt/trustedge-phase1-integration/artifacts/phase1-release-pin")
    pin.verify()
    mods = pin.load_scoring_stack()
    try:
        b = load_validated_physical_bundle(
            bytes(rec["blob"]),
            metadata_sklearn_version=rec["sklearn_version"],
            runtime_sklearn_version=sklearn.__version__,
            detection_mod=mods["detection"],
            context="classA",
        )
        print(
            "COMPAT_OK",
            True,
            "bundle_sklearn",
            b.get("sklearn_version"),
            "origin",
            b.get("origin"),
            "keys",
            sorted(b.keys()),
        )
    except ModelCompatError as e:
        print("COMPAT_OK", False, str(e))
    n_after = c.execute(
        "SELECT COUNT(*) c FROM windows WHERE mac=? AND reason=? "
        "AND window_start>=? AND score IS NOT NULL",
        (MAC, "scored", rec["updated_at"]),
    ).fetchone()["c"]
    print("SCORED_AFTER_TRAIN", n_after)
    print("SCORED_RECENT")
    for r in c.execute(
        "SELECT window_start, packet_count, reason, score FROM windows "
        "WHERE mac=? AND reason=? AND score IS NOT NULL "
        "ORDER BY window_start DESC LIMIT 8",
        (MAC, "scored"),
    ):
        print(
            " ",
            dict(r),
            time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r["window_start"])),
        )
else:
    print("NO_MODEL")

st = json.loads(Path(STATE).read_text())
print(
    "STATE_STATUS",
    st.get("evaluator_status"),
    "ENF",
    st.get("enforcement_available"),
    "SK",
    st.get("sklearn_version"),
)
print("DROPS", st.get("queue_drop_counters"), "IPC", st.get("ipc_failure_counters"))
print("SEQ", st.get("sequence_watermark_health"))
for d in st.get("devices", []):
    if d["mac"] == MAC:
        print("LAPTOP_STATE", json.dumps(d, sort_keys=True))
