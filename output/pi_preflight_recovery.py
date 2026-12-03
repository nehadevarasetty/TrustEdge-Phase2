"""Read-only preflight against lab_lab-db copy inside container."""
import hashlib
import json
import os
import pickle
import shutil
import sqlite3
import sys

import numpy as np
from sklearn.preprocessing import StandardScaler
from sklearn.ensemble import IsolationForest

from trustedge.detection import isolation_score, train_if, validate, BASELINE_WINDOWS
from trustedge.features import FEATURE_SCHEMA

SRC = "/data/lab.sqlite"
DST = "/tmp/preflight.sqlite"
IPS = [
    "172.20.0.10",
    "172.20.0.11",
    "172.20.0.12",
    "172.20.0.13",
    "172.20.0.14",
]


def copy_db():
    shutil.copy2(SRC, DST)
    for ext in ("-wal", "-shm"):
        p = SRC + ext
        if os.path.exists(p):
            shutil.copy2(p, DST + ext)


def main():
    copy_db()
    con = sqlite3.connect(DST)
    print("=== METADATA ===")
    for k, v in con.execute("select key, value from metadata"):
        if any(x in k.lower() for x in ("password", "secret", "token")):
            continue
        print(k, "=", v)

    print("\n=== DEVICES ===")
    devices = {}
    material_ok = True
    for ip, state in con.execute("select ip, state from devices order by ip"):
        d = json.loads(state)
        devices[ip] = d
        bl = d.get("baseline") or []
        mi = d.get("model_info") or {}
        print(
            json.dumps(
                {
                    "ip": ip,
                    "name": d.get("name"),
                    "epoch": d.get("epoch"),
                    "generation": d.get("generation"),
                    "desired_tier": d.get("desired_tier"),
                    "applied_tier": d.get("applied_tier"),
                    "trust": d.get("trust"),
                    "learning": d.get("learning"),
                    "baseline_n": len(bl) if isinstance(bl, list) else bl,
                    "detection_windows": d.get("detection_windows"),
                    "IF": bool(mi.get("isolation_forest")),
                    "AE": bool(mi.get("autoencoder")),
                    "feature_schema": d.get("feature_schema"),
                }
            )
        )
        if ip not in IPS:
            material_ok = False
        if d.get("generation") != 1:
            print("NOTE generation!=1 for", ip)
        if len(bl) != BASELINE_WINDOWS:
            print("ALERT baseline_n!=50", ip)
            material_ok = False

    print("\n=== MODEL CONSISTENCY vs BASELINE ===")
    for ip in IPS:
        d = devices[ip]
        row = con.execute("select payload from models where ip=?", (ip,)).fetchone()
        if not row:
            print(ip, "NO MODEL")
            material_ok = False
            continue
        blob = row[0]
        bundle = pickle.loads(blob)
        identity_ok = bundle.get("identity") == (d.get("epoch"), d.get("generation"))
        # Compare scaler mean to baseline mean (first 4 dims)
        B = np.asarray(d["baseline"], dtype=float)
        sm = np.asarray(bundle["scaler"].mean_, dtype=float)
        delta = np.abs(sm - B.mean(axis=0))
        # Re-score baseline under current model
        scores = [isolation_score(bundle, row) for row in d["baseline"]]
        arr = np.asarray(scores, float)
        # Would reconstructed train_if match current? fingerprint scaler
        recon = train_if(d["baseline"], d)
        recon_scaler = recon["scaler"].mean_
        scaler_matches_baseline = np.allclose(sm, B.mean(axis=0), rtol=0, atol=1e-6)
        print(
            ip,
            d.get("name"),
            "blob_bytes",
            len(blob),
            "identity_ok",
            identity_ok,
            "has_ae",
            "ae_model" in bundle,
            "scaler_matches_baseline_mean",
            bool(scaler_matches_baseline),
            "baseline_rescore_mean",
            round(float(arr.mean()), 4),
            "pct>=0.5",
            round(float(100 * np.mean(arr >= 0.5)), 2),
            "pct>=0.7",
            round(float(100 * np.mean(arr >= 0.7)), 2),
            "max_scaler_delta",
            float(delta.max()),
        )
        if ip == "172.20.0.10" and scaler_matches_baseline:
            print("NOTE laptop already consistent — recovery may be unnecessary")
        if ip != "172.20.0.10" and not scaler_matches_baseline:
            print("ALERT non-laptop inconsistent with baseline")
            material_ok = False

    print("\n=== MATERIAL_OK", material_ok, "===")
    return 0 if material_ok else 2


if __name__ == "__main__":
    sys.exit(main())
