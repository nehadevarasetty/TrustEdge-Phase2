#!/usr/bin/env python3
"""Pretty-print residual anomaly windows from obs_anomaly_report.json."""
from __future__ import annotations

import json

r = json.load(open("/tmp/obs_anomaly_report.json"))
print("BASELINE MEDIANS")
for name, m in r["baseline_medians"].items():
    print(f"  {name}: {m}")

for name, s in r["summary"].items():
    total = s["total"]
    print(f"\n======== {name} total={total} labels={s['by_label']} epoch={s['by_epoch']} ========")
    for w in s["windows"]:
        dur = w["duration"]
        dur_s = None if dur is None else round(dur, 2)
        print(
            f"  {w['ts']} score={w['score']} pkts={w['pkts']} "
            f"dur={dur_s} syn={w['syn']} epoch={w['epoch']} labels={w['labels']}"
        )
        fm = w.get("feature_map") or {}
        keys = [
            "total_packets",
            "total_bytes",
            "duration",
            "mean_iat",
            "syn_count",
            "mean_size",
            "std_size",
            "std_iat",
        ]
        slim = {}
        for k in keys:
            v = fm.get(k)
            if isinstance(v, float):
                slim[k] = round(v, 3)
            else:
                slim[k] = v
        print(f"    {slim}")
