#!/usr/bin/env python3
"""Classify residual anomalous Docker windows (runs on Pi)."""
from __future__ import annotations

import json
import subprocess
from statistics import mean, median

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

NAMES = {
    "172.20.0.10": "laptop",
    "172.20.0.11": "camera",
    "172.20.0.12": "thermo",
    "172.20.0.13": "phone",
    "172.20.0.14": "printer",
}

PRIOR_T0 = "2026-11-20 09:02:29+00"
PRINTER_FIX = "2026-11-20 09:13:00+00"


def psql(sql: str) -> str:
    return subprocess.check_output(
        [
            "docker",
            "exec",
            "trustedge-lab-postgres",
            "psql",
            "-U",
            "trustedge",
            "-d",
            "trustedge",
            "-t",
            "-A",
            "-F",
            "\t",
            "-c",
            sql,
        ],
        text=True,
    ).strip()


def load_baselines():
    out = subprocess.check_output(
        [
            "docker",
            "exec",
            "trustedge-lab-firewall",
            "python3",
            "-c",
            r"""
import os, json, numpy as np
from sqlalchemy import create_engine, text
from trustedge.features import FEATURE_NAMES
eng = create_engine(os.environ["TRUSTEDGE_DATABASE_URL"])
out = {}
with eng.connect() as c:
    for ip in ["172.20.0.10","172.20.0.11","172.20.0.12","172.20.0.13","172.20.0.14"]:
        st = c.execute(text("select state from devices where ip=:ip"), {"ip": ip}).scalar()
        X = np.asarray(st["baseline"], float)
        out[ip] = {
            "n": len(X),
            "mean": X.mean(axis=0).tolist(),
            "median": np.median(X, axis=0).tolist(),
            "p90": np.percentile(X, 90, axis=0).tolist(),
            "max": X.max(axis=0).tolist(),
        }
print(json.dumps(out))
""",
        ],
        text=True,
    )
    return json.loads(out)


def classify(feat, baseline, score, pkts, epoch_label):
    """Return evidence-based labels for an anomalous window."""
    labels = []
    if feat is None or baseline is None:
        return ["unknown_features"]
    dur = feat[2]
    syn = feat[6]
    pkt = feat[0]
    b_syn = baseline["median"][6]
    b_pkt = baseline["median"][0]
    b_dur_p90 = baseline["p90"][2]
    b_syn_p90 = baseline["p90"][6]
    b_pkt_p90 = baseline["p90"][0]

    # Two bursts in one 60s flush: long duration + roughly 2x syn/packets
    if dur >= 40 and syn >= max(2.5, b_syn_p90 * 1.5) and pkt >= b_pkt_p90 * 1.4:
        labels.append("two_bursts_one_window")
    elif dur >= 40 and pkt >= b_pkt * 1.5:
        labels.append("long_duration_idle_span")

    # Delayed FIN/ACK / sparse leftover: low packets but still scored somehow
    # (post-fix these should be sparse-skipped; if present pre-skip)
    if pkts is not None and pkts < 5:
        labels.append("insufficient_or_fin_spill")

    # Printer rate flood
    if epoch_label == "pre_printer_fix" and pkt >= 800:
        labels.append("printer_rate_flood_0.40s")

    # Volume well above baseline without long duration → sensitivity / gen mismatch
    if dur < 15 and (pkt > b_pkt_p90 * 1.8 or syn > b_syn_p90 * 1.8):
        labels.append("volume_above_baseline_envelope")

    # Compact but still high score → model sensitivity on other axes
    if dur < 10 and pkt <= b_pkt_p90 * 1.3 and score and score >= 0.7:
        labels.append("compact_but_model_sensitive")

    if not labels:
        labels.append("unclassified_benign_mismatch")
    return labels


def main():
    baselines = load_baselines()
    sql = f"""
SELECT ip, ts::text, detail->>'reason', coalesce(detail->>'score',''),
       detail->>'packets', detail->>'size', detail->'features'::text
FROM feature_windows
WHERE ts >= '{PRIOR_T0}'::timestamptz
  AND ip LIKE '172.20.%'
  AND (
    detail->>'reason' = 'insufficient_packets'
    OR (detail->>'reason' = 'ml' AND (detail->>'score')::float >= 0.7)
  )
ORDER BY ip, ts
"""
    # features as jsonb text
    sql = """
SELECT ip, ts::text, detail->>'reason', coalesce(detail->>'score',''),
       detail->>'packets', detail->>'size', detail->'features'
FROM feature_windows
WHERE ts >= '2026-11-20 09:02:29+00'::timestamptz
  AND ip LIKE '172.20.%'
  AND (
    detail->>'reason' = 'insufficient_packets'
    OR (detail->>'reason' = 'ml' AND (detail->>'score')::float >= 0.7)
  )
ORDER BY ip, ts
"""
    raw = psql(sql)
    rows = []
    for line in raw.splitlines():
        if not line.strip():
            continue
        ip, ts, reason, score, pkts, size, feats = line.split("\t")
        feat = json.loads(feats) if feats and feats not in ("", "null") else None
        epoch = "pre_printer_fix" if ts < PRINTER_FIX.replace("+00", "") else "post_printer_fix"
        # ts compare: use string compare on ISO-ish
        epoch = "pre_printer_fix" if ts < "2026-11-20 09:13:00" else "post_printer_fix"
        rec = {
            "ip": ip,
            "name": NAMES.get(ip, ip),
            "ts": ts,
            "reason": reason,
            "score": float(score) if score else None,
            "pkts": int(float(pkts)) if pkts else None,
            "size": int(float(size)) if size else None,
            "features": feat,
            "epoch": epoch,
        }
        if feat:
            rec["feature_map"] = {FEATURE_NAMES[i]: feat[i] for i in range(len(FEATURE_NAMES))}
            rec["labels"] = classify(
                feat, baselines.get(ip), rec["score"], rec["pkts"], epoch
            )
        else:
            rec["labels"] = ["no_features"]
        rows.append(rec)

    summary = {}
    for r in rows:
        key = r["name"]
        summary.setdefault(key, {"total": 0, "by_label": {}, "by_epoch": {}, "windows": []})
        summary[key]["total"] += 1
        summary[key]["by_epoch"][r["epoch"]] = summary[key]["by_epoch"].get(r["epoch"], 0) + 1
        for lab in r["labels"]:
            summary[key]["by_label"][lab] = summary[key]["by_label"].get(lab, 0) + 1
        summary[key]["windows"].append(
            {
                "ts": r["ts"],
                "score": r["score"],
                "pkts": r["pkts"],
                "duration": None if not r.get("features") else r["features"][2],
                "syn": None if not r.get("features") else r["features"][6],
                "epoch": r["epoch"],
                "labels": r["labels"],
                "feature_map": r.get("feature_map"),
            }
        )

    report = {
        "prior_t0": PRIOR_T0,
        "printer_fix": PRINTER_FIX,
        "baseline_medians": {
            NAMES[ip]: {
                FEATURE_NAMES[i]: baselines[ip]["median"][i] for i in (0, 1, 2, 6, 7)
            }
            for ip in baselines
        },
        "summary": summary,
        "all_count": len(rows),
    }
    path = "/tmp/obs_anomaly_report.json"
    with open(path, "w") as f:
        json.dump(report, f, indent=2)
    print(json.dumps({"wrote": path, "anom_count": len(rows), "summary": {
        k: {"total": v["total"], "by_label": v["by_label"], "by_epoch": v["by_epoch"]}
        for k, v in summary.items()
    }}, indent=2))


if __name__ == "__main__":
    main()
