"""Read-only: baseline vs detection feature/IF score forensics on Pi lab.sqlite."""
from __future__ import annotations

import json
import os
import pickle
import shutil
import sqlite3
import sys
import warnings

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

SRC = sys.argv[1] if len(sys.argv) > 1 else "/data/lab.sqlite"
DST = "/tmp/lab_ml_ro.sqlite"
IPS = [
    "172.20.0.10",
    "172.20.0.11",
    "172.20.0.12",
    "172.20.0.13",
    "172.20.0.14",
]
FEATURE_NAMES = (
    "total_packets",
    "total_bytes",
    "duration",
    "mean_iat",
    "unique_dports",
    "unique_destinations",
    "syn_count",
    "mean_size",
    "std_size",
    "tcp_fraction",
    "udp_fraction",
    "icmp_fraction",
    "std_iat",
    "destination_port_entropy",
)
NOISE_FLOOR = 0.50
ANOMALY_THRESHOLD = 0.70


def copy_db(src, dst):
    shutil.copy2(src, dst)
    for ext in ("-wal", "-shm"):
        p = src + ext
        if os.path.exists(p):
            shutil.copy2(p, dst + ext)


def isolation_score(bundle, features):
    X = np.asarray(features, dtype=float).reshape(1, -1)
    raw = bundle["model"].score_samples(bundle["scaler"].transform(X))[0]
    c = bundle["calibration"]
    denom = max(abs(c["baseline_min"] - c["baseline_mean"]), 0.001)
    value = float(np.clip((c["baseline_mean"] - raw) / denom, 0, 1))
    return float(raw), round(value, 4)


def feat_stats(matrix):
    X = np.asarray(matrix, dtype=float)
    return {
        "n": int(X.shape[0]),
        "dim": int(X.shape[1]) if X.ndim == 2 else None,
        "mean": X.mean(axis=0).tolist(),
        "std": X.std(axis=0).tolist(),
        "min": X.min(axis=0).tolist(),
        "max": X.max(axis=0).tolist(),
    }


def top_diffs(base_mean, det_mean, base_std, names, k=8):
    diffs = []
    for i, name in enumerate(names):
        b, d, s = base_mean[i], det_mean[i], max(base_std[i], 1e-9)
        diffs.append((abs(d - b) / s, name, b, d, d - b, s))
    diffs.sort(reverse=True)
    return diffs[:k]


def main():
    copy_db(SRC, DST)
    con = sqlite3.connect(DST)

    print("=== SKLEARN / SCHEMA IN CONTAINER ===")
    import sklearn
    from trustedge.features import FEATURE_SCHEMA, FEATURE_NAMES as FN

    print("sklearn", sklearn.__version__)
    print("FEATURE_SCHEMA", FEATURE_SCHEMA)
    print("FEATURE_NAMES", list(FN))
    assert list(FN) == list(FEATURE_NAMES)

    devices = {}
    for ip, state in con.execute("select ip, state from devices order by ip"):
        devices[ip] = json.loads(state)

    models = {}
    for ip, payload in con.execute("select ip, payload from models"):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            models[ip] = pickle.loads(payload)

    for ip in IPS:
        d = devices[ip]
        print(f"\n{'='*72}")
        print(f"DEVICE {d.get('name')} ({ip}) type={d.get('device_type')} gen={d.get('generation')}")
        print(
            f"tier={d.get('desired_tier')} trust={d.get('trust')} "
            f"detection_windows={d.get('detection_windows')} "
            f"learning={d.get('learning')} feature_schema={d.get('feature_schema')}"
        )
        mi = d.get("model_info") or {}
        print("model_info", mi)

        bl = d.get("baseline") or []
        print(f"baseline_n={len(bl)} typesample={type(bl[0]).__name__ if bl else None}")
        if not bl:
            print("NO BASELINE STORED")
            continue

        # shape / dtype checks
        lens = {len(v) for v in bl}
        types = {type(v[0]).__name__ for v in bl if v}
        print(f"baseline_dims={lens} element_types={types}")
        if lens != {14}:
            print("BASELINE DIMENSION MISMATCH")
            continue

        B = np.asarray(bl, dtype=float)
        bstat = feat_stats(B)
        print("baseline_mean", [round(x, 4) for x in bstat["mean"]])
        print("baseline_std ", [round(x, 4) for x in bstat["std"]])

        bundle = models.get(ip)
        if bundle is None:
            print("NO MODEL BLOB")
            continue

        print(
            "bundle keys",
            sorted(bundle.keys()),
            "schema",
            bundle.get("schema"),
            "sklearn",
            bundle.get("sklearn_version"),
            "identity",
            bundle.get("identity"),
            "device_epoch_gen",
            (d.get("epoch"), d.get("generation")),
        )
        print(
            "IF type",
            type(bundle["model"]).__name__,
            "contamination",
            getattr(bundle["model"], "contamination", None),
            "n_features_in",
            getattr(bundle["model"], "n_features_in_", None),
        )
        print(
            "scaler mean[:4]",
            [round(float(x), 4) for x in bundle["scaler"].mean_[:4]],
            "scale[:4]",
            [round(float(x), 4) for x in bundle["scaler"].scale_[:4]],
        )
        cal = bundle["calibration"]
        print(
            "calibration",
            {k: (round(v, 6) if isinstance(v, float) else v) for k, v in cal.items()},
        )
        print("has_ae", "ae_model" in bundle, "ae_threshold", cal.get("ae_threshold"))

        # Re-score all baseline vectors with persisted IF
        base_raw, base_val = [], []
        for v in bl:
            r, val = isolation_score(bundle, v)
            base_raw.append(r)
            base_val.append(val)
        print(
            "baseline_rescored: raw_mean",
            round(float(np.mean(base_raw)), 6),
            "raw_min",
            round(float(np.min(base_raw)), 6),
            "raw_max",
            round(float(np.max(base_raw)), 6),
            "anom_mean",
            round(float(np.mean(base_val)), 4),
            "anom_max",
            round(float(np.max(base_val)), 4),
            "frac>=0.5",
            round(float(np.mean([x >= NOISE_FLOOR for x in base_val])), 3),
            "frac>=0.7",
            round(float(np.mean([x >= ANOMALY_THRESHOLD for x in base_val])), 3),
        )
        # Consistency: calibration should match score_samples on training set IF model
        # was NOT refit. If refit with anchors preserved, baseline_raw vs cal diverge.
        print(
            "cal_vs_baseline_raw: cal_mean",
            round(cal["baseline_mean"], 6),
            "rescored_mean",
            round(float(np.mean(base_raw)), 6),
            "delta_mean",
            round(cal["baseline_mean"] - float(np.mean(base_raw)), 6),
            "cal_min",
            round(cal["baseline_min"], 6),
            "rescored_min",
            round(float(np.min(base_raw)), 6),
            "delta_min",
            round(cal["baseline_min"] - float(np.min(base_raw)), 6),
        )
        refits = int(d.get("detection_windows") or 0) // 100
        print(
            f"detection_windows={d.get('detection_windows')} implied_periodic_IF_refits={refits}"
        )

        # Windows: collect ml-scored and any with features
        rows = con.execute(
            "select id, ts, detail from windows where ip=? order by id asc", (ip,)
        ).fetchall()
        ml_rows = []
        feat_rows = []
        for i, ts, detail in rows:
            w = json.loads(detail)
            feats = w.get("features")
            if isinstance(feats, list) and len(feats) == 14:
                feat_rows.append((i, ts, w))
            if w.get("reason") == "ml" and w.get("score") is not None:
                ml_rows.append((i, ts, w))

        print(
            f"windows_retained={len(rows)} with_14_features={len(feat_rows)} ml_scored={len(ml_rows)}"
        )
        if not ml_rows:
            print(
                "CANNOT_RECOVER_POST_BASELINE_SCORES: no reason=ml windows in retention "
                "(likely aged out by 300-window cap while quarantined)."
            )
        else:
            print("earliest_ml", ml_rows[0][1], "score", ml_rows[0][2].get("score"),
                  "trust", ml_rows[0][2].get("trust"), "desired", ml_rows[0][2].get("desired_tier"))
            print("latest_ml", ml_rows[-1][1], "score", ml_rows[-1][2].get("score"),
                  "trust", ml_rows[-1][2].get("trust"), "desired", ml_rows[-1][2].get("desired_tier"))
            scores = [float(w.get("score")) for _, _, w in ml_rows]
            print(
                "ml_score_stats n",
                len(scores),
                "mean",
                round(float(np.mean(scores)), 4),
                "median",
                round(float(np.median(scores)), 4),
                "frac>=0.5",
                round(float(np.mean([s >= 0.5 for s in scores])), 3),
                "frac>=0.7",
                round(float(np.mean([s >= 0.7 for s in scores])), 3),
                "frac==1.0",
                round(float(np.mean([s >= 0.999 for s in scores])), 3),
            )
            # first 20 ml windows
            print("first_20_ml_windows:")
            for _, ts, w in ml_rows[:20]:
                print(
                    f"  {ts} score={w.get('score')} ae_sup={w.get('ae_suppressed')} "
                    f"trust={w.get('trust')} desired={w.get('desired_tier')} "
                    f"pkts={w.get('packets')} bytes={w.get('bytes')} dst={w.get('dst')} "
                    f"dport={w.get('dport')} proto={w.get('proto')}"
                )
            # last 10 before quarantine if present
            pre_q = [r for r in ml_rows if r[2].get("desired_tier") != "QUARANTINE"]
            print(f"ml_windows_before_Q_mark={len(pre_q)}")
            if pre_q:
                print("last_8_ml_before_Q_or_end:")
                for _, ts, w in pre_q[-8:]:
                    feats = w.get("features")
                    raw, val = isolation_score(bundle, feats)
                    print(
                        f"  {ts} stored_score={w.get('score')} rescored={val} raw={round(raw,6)} "
                        f"ae_sup={w.get('ae_suppressed')} pkts={w.get('packets')} "
                        f"bytes={w.get('bytes')} mean_size_feat={round(feats[7],2) if feats else None}"
                    )

            # Feature compare: baseline vs earliest ml windows with features
            early = []
            for _, _, w in ml_rows[:30]:
                f = w.get("features")
                if isinstance(f, list) and len(f) == 14:
                    early.append(f)
            if early:
                E = np.asarray(early, dtype=float)
                estat = feat_stats(E)
                print("early_ml_feature_mean", [round(x, 4) for x in estat["mean"]])
                print("TOP feature shifts (z vs baseline std):")
                for z, name, b, det, delta, s in top_diffs(
                    bstat["mean"], estat["mean"], bstat["std"], FEATURE_NAMES
                ):
                    print(
                        f"  {name}: baseline_mean={b:.4f} early_ml_mean={det:.4f} "
                        f"delta={delta:.4f} z={z:.2f} (base_std={s:.4f})"
                    )

        # Also compare baseline vs last 30 feature windows (may be quarantined traffic)
        recent = []
        for _, _, w in feat_rows[-30:]:
            recent.append(w["features"])
        if recent:
            R = np.asarray(recent, dtype=float)
            rstat = feat_stats(R)
            print("recent_feature_mean(last30)", [round(x, 4) for x in rstat["mean"]])
            print("TOP shifts baseline vs recent(last30) — NOTE may include post-Q policy shift:")
            for z, name, b, det, delta, s in top_diffs(
                bstat["mean"], rstat["mean"], bstat["std"], FEATURE_NAMES
            ):
                print(
                    f"  {name}: base={b:.4f} recent={det:.4f} delta={delta:.4f} z={z:.2f}"
                )
            # traffic summary from recent windows
            pkts = [w.get("packets") for _, _, w in feat_rows[-30:]]
            byts = [w.get("bytes") for _, _, w in feat_rows[-30:]]
            dsts = [w.get("dst") for _, _, w in feat_rows[-30:]]
            print(
                "recent_traffic packets_mean",
                round(float(np.mean([p for p in pkts if p is not None])), 2),
                "bytes_mean",
                round(float(np.mean([b for b in byts if b is not None])), 2),
                "unique_dst_values",
                sorted({str(x) for x in dsts})[:8],
            )

        # Baseline traffic summary from first/last baseline-era: use learning windows if any remain
        learn = [
            (ts, w)
            for _, ts, w in (
                (i, t, json.loads(d)) for i, t, d in rows
            )
            if w.get("reason") == "learning"
        ]
        # rows already parsed above differently; redo quickly
        learn = []
        for _, ts, detail in rows:
            w = json.loads(detail)
            if w.get("reason") == "learning":
                learn.append((ts, w))
        print(f"learning_windows_in_retention={len(learn)}")
        if learn:
            print("last_learning_window", learn[-1][0], "pkts", learn[-1][1].get("packets"),
                  "bytes", learn[-1][1].get("bytes"), "dst", learn[-1][1].get("dst"))

        # Synthetic: score baseline mean vector and a few percentiles
        mean_vec = B.mean(axis=0).tolist()
        raw, val = isolation_score(bundle, mean_vec)
        print(f"score(baseline_mean_vector): raw={round(raw,6)} anom={val}")

        # Check scaler n_features matches
        print(
            "preprocess_match: scaler.n_features_in_",
            bundle["scaler"].n_features_in_,
            "model.n_features_in_",
            bundle["model"].n_features_in_,
            "ae" if "ae_model" not in bundle else f"ae.n_features_in_={bundle['ae_model'].n_features_in_}",
        )


if __name__ == "__main__":
    main()
