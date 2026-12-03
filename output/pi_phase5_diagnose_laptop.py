#!/usr/bin/env python3
"""Diagnose high post-lift IF scores for Studio laptop without changing policy."""
from __future__ import annotations

import json
import subprocess
import textwrap

SCRIPT = textwrap.dedent(
    r"""
import hashlib, json, pickle, sqlite3, sys, os, inspect
import numpy as np

IP = "172.20.0.10"
sys.path.insert(0, "/opt/trustedge-p1-stage")
sys.path.insert(0, "/app")
from trustedge import detection

print("detection_file", inspect.getfile(detection))
src = open(inspect.getfile(detection)).read()
# Freeze markers: rolling IF refit removed
print("has_%100_train_if", ("% 100" in src) and ("train_if" in src))
print("has_freeze_comment", "Periodic Isolation" in src or "rolling IF" in src.lower() or "baseline IF model" in src)
print("sklearn", detection.sklearn.__version__)

con = sqlite3.connect("/var/lib/trustedge/lab.sqlite")
con.row_factory = sqlite3.Row
tables = [r[0] for r in con.execute("select name from sqlite_master where type='table'").fetchall()]
print("tables", tables)

dev_row = con.execute("select ip, state from devices where ip=?", (IP,)).fetchone()
state = json.loads(dev_row["state"]) if isinstance(dev_row["state"], str) else pickle.loads(dev_row["state"])
# state may already be dict from json
if isinstance(dev_row["state"], (bytes, memoryview)):
    try:
        state = json.loads(bytes(dev_row["state"]).decode())
    except Exception:
        state = pickle.loads(bytes(dev_row["state"]))
else:
    state = json.loads(dev_row["state"]) if isinstance(dev_row["state"], str) else dev_row["state"]

print("device", {k: state.get(k) for k in (
    "ip","name","device_type","rate","desired_tier","applied_tier","trust",
    "generation","epoch","learning","anomaly_streak","normal_streak",
    "detection_windows","model_info"
)})
baseline = state.get("baseline") or []
rolling = state.get("rolling") or []
print("baseline_len", len(baseline), "rolling_len", len(rolling))
Xb = np.asarray(baseline, dtype=float)
print("baseline_shape", Xb.shape)
if Xb.size:
    print("baseline_feat0_packets", {
        "min": float(Xb[:,0].min()), "max": float(Xb[:,0].max()),
        "mean": float(Xb[:,0].mean()), "std": float(Xb[:,0].std()),
    })
    print("baseline_feat_means", [round(float(x),4) for x in Xb.mean(axis=0)])
    print("baseline_feat_stds", [round(float(x),4) for x in Xb.std(axis=0)])

blob = con.execute("select payload from models where ip=?", (IP,)).fetchone()[0]
print("model_sha256", hashlib.sha256(blob).hexdigest(), "bytes", len(blob))
bundle = pickle.loads(blob)
print("bundle_keys", sorted(bundle.keys()))
print("identity", bundle.get("identity"), "origin", bundle.get("origin"))
print("has_ae", "ae_model" in bundle)
cal = bundle.get("calibration") or {}
print("calibration", {k: cal.get(k) for k in ("name","baseline_min","baseline_mean","baseline_std","ae_threshold")})
print("model_info_device", state.get("model_info"))

# Rescore baselines
bscores = np.array([detection.isolation_score(bundle, v) for v in Xb])
print("baseline_isolation_rescore", {
    "n": int(bscores.size),
    "min": float(bscores.min()), "max": float(bscores.max()),
    "mean": float(bscores.mean()), "p50": float(np.median(bscores)),
    "p90": float(np.quantile(bscores, .9)),
    "frac_ge_0_5": float((bscores >= .5).mean()),
    "frac_ge_0_7": float((bscores >= .7).mean()),
})
# Also full score() path (AE may suppress)
full = [detection.score(bundle, v) for v in Xb]
print("baseline_score_path", {
    "mean_if": float(np.mean([s for s,_ in full])),
    "frac_ae_suppressed": float(np.mean([1 if sup else 0 for _,sup in full])),
})

# Recent windows from storage
wcols = [r[1] for r in con.execute("pragma table_info(windows)")]
print("windows_cols", wcols)
wins = con.execute("select * from windows where ip=? order by ts desc limit 15", (IP,)).fetchall()
print("recent_windows")
recent_scores = []
recent_pkts = []
for w in reversed(wins):
    wd = dict(zip(wcols, w))
    print({k: wd.get(k) for k in ("ts","reason","score","trust","packets","desired_tier","ae_suppressed","hard") if k in wd})
    if wd.get("reason") == "ml" and wd.get("score") is not None:
        recent_scores.append(float(wd["score"]))
        if wd.get("packets") is not None:
            recent_pkts.append(float(wd["packets"]))

if recent_scores:
    print("postlift_ml_summary", {
        "n": len(recent_scores),
        "scores": recent_scores,
        "frac_ge_0_7": float(np.mean([s>=.7 for s in recent_scores])),
        "mean": float(np.mean(recent_scores)),
        "packets": recent_pkts,
        "pkt_mean": float(np.mean(recent_pkts)) if recent_pkts else None,
    })

# If window features stored, compare to baseline
feat_key = None
for k in ("features","vector","x"):
    if k in wcols:
        feat_key = k
        break
if feat_key:
    Xw = []
    for w in wins:
        wd = dict(zip(wcols, w))
        if wd.get("reason") != "ml":
            continue
        v = wd.get(feat_key)
        if v is None:
            continue
        if isinstance(v, (bytes, memoryview)):
            try:
                v = pickle.loads(bytes(v))
            except Exception:
                v = json.loads(bytes(v).decode())
        elif isinstance(v, str):
            try:
                v = json.loads(v)
            except Exception:
                v = pickle.loads(v.encode())
        Xw.append(np.asarray(v, dtype=float).reshape(-1))
    if Xw:
        Xw = np.asarray(Xw, dtype=float)
        print("window_feat_shape", Xw.shape)
        print("window_feat0", {"min": float(Xw[:,0].min()), "max": float(Xw[:,0].max()), "mean": float(Xw[:,0].mean())})
        print("window_feat_means", [round(float(x),4) for x in Xw.mean(axis=0)])
        # mahalanobis-ish z vs baseline mean/std
        mu, sd = Xb.mean(0), Xb.std(0)
        sd = np.where(sd < 1e-9, 1.0, sd)
        z = np.abs((Xw - mu) / sd)
        print("mean_abs_z_per_feat", [round(float(x),3) for x in z.mean(0)])
        print("max_mean_abs_z_feat_idx", int(z.mean(0).argmax()), float(z.mean(0).max()))

# Other four model hashes vs backup
print("model_hashes_live")
for ip in ["172.20.0.10","172.20.0.11","172.20.0.12","172.20.0.13","172.20.0.14"]:
    b = con.execute("select payload from models where ip=?", (ip,)).fetchone()[0]
    print(ip, hashlib.sha256(b).hexdigest())

import pathlib
bak = pathlib.Path("/home/pi/trustedge-backups/recovery-20261108T132113Z/models")
if bak.exists():
    print("model_hashes_backup_export")
    for p in sorted(bak.glob("*.pkl")):
        print(p.name, hashlib.sha256(p.read_bytes()).hexdigest())
"""
)


def main():
    out = subprocess.check_output(
        ["docker", "exec", "-i", "trustedge-lab-firewall", "python3", "-c", SCRIPT],
        text=True,
        stderr=subprocess.STDOUT,
    )
    print(out)


if __name__ == "__main__":
    main()
