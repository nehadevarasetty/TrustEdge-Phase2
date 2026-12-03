#!/usr/bin/env python3
"""Deep root-cause probe on Pi: baseline vs live features for all 5 devices."""
from __future__ import annotations

import hashlib
import json
import math
import subprocess
from pathlib import Path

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
IPS = [
    "172.20.0.10",
    "172.20.0.11",
    "172.20.0.12",
    "172.20.0.13",
    "172.20.0.14",
]


SCRIPT = r"""
import hashlib, json, math, pickle, sqlite3, sys
import numpy as np
sys.path.insert(0, '/opt/trustedge')
from trustedge import detection
from trustedge.features import FEATURE_NAMES

IPS = ['172.20.0.10','172.20.0.11','172.20.0.12','172.20.0.13','172.20.0.14']
con = sqlite3.connect('/var/lib/trustedge/lab.sqlite')
con.row_factory = sqlite3.Row

def stats(X):
    X = np.asarray(X, dtype=float)
    if X.size == 0:
        return None
    return {
        'n': int(X.shape[0]),
        'mean': [round(float(x),4) for x in X.mean(0)],
        'std': [round(float(x),4) for x in X.std(0)],
        'min': [round(float(x),4) for x in X.min(0)],
        'max': [round(float(x),4) for x in X.max(0)],
        'p10': [round(float(x),4) for x in np.quantile(X, .1, axis=0)],
        'p90': [round(float(x),4) for x in np.quantile(X, .9, axis=0)],
    }

def zscore_compare(base, live):
    b = np.asarray(base, float); l = np.asarray(live, float)
    if b.size == 0 or l.size == 0:
        return None
    mu, sd = b.mean(0), b.std(0)
    sd = np.where(sd < 1e-9, 1.0, sd)
    z = np.abs((l.mean(0) - mu) / sd)
    return {
        'mean_abs_z': [round(float(x),3) for x in z],
        'worst_feat': FEATURE_NAMES[int(z.argmax())],
        'worst_z': round(float(z.max()),3),
        'pkt_base_mean': round(float(mu[0]),3),
        'pkt_live_mean': round(float(l.mean(0)[0]),3),
        'pkt_base_max': round(float(b[:,0].max()),3),
        'pkt_live_max': round(float(l[:,0].max()),3),
    }

out = {'devices': {}, 'feature_names': list(FEATURE_NAMES)}
for ip in IPS:
    st = json.loads(con.execute('select state from devices where ip=?', (ip,)).fetchone()[0])
    blob = con.execute('select payload from models where ip=?', (ip,)).fetchone()[0]
    bundle = pickle.loads(blob)
    baseline = np.asarray(st.get('baseline') or [], dtype=float)
    rolling = np.asarray(st.get('rolling') or [], dtype=float)

    # windows with features
    wins = []
    for ts, detail in con.execute('select ts, detail from windows where ip=? order by id desc limit 80', (ip,)):
        d = json.loads(detail)
        d['ts'] = ts
        wins.append(d)

    ml = [w for w in wins if w.get('reason') == 'ml' and w.get('features')]
    q = [w for w in wins if w.get('reason') == 'quarantined' and w.get('features')]
    X_ml = np.asarray([w['features'] for w in ml], dtype=float) if ml else np.zeros((0,14))
    X_q = np.asarray([w['features'] for w in q], dtype=float) if q else np.zeros((0,14))

    # IF scores on baseline / ml / q features
    def score_rows(X):
        if X.size == 0:
            return []
        return [float(detection.isolation_score(bundle, row)) for row in X]

    b_scores = score_rows(baseline)
    ml_scores = score_rows(X_ml)
    # AE path
    def full_score_rows(X):
        rows=[]
        for row in X:
            v, sup = detection.score(bundle, row)
            rows.append({'if': float(detection.isolation_score(bundle, row)), 'final': float(v), 'ae_sup': bool(sup)})
        return rows

    cal = bundle.get('calibration') or {}
    info = {
        'name': st.get('name'),
        'type': st.get('device_type'),
        'rate': st.get('rate'),
        'tier': st.get('desired_tier'),
        'trust': st.get('trust'),
        'generation': st.get('generation'),
        'epoch': st.get('epoch'),
        'learning': st.get('learning'),
        'model_sha256': hashlib.sha256(blob).hexdigest(),
        'has_ae': 'ae_model' in bundle,
        'identity': list(bundle.get('identity') or ()),
        'calibration': {k: cal.get(k) for k in ('baseline_min','baseline_mean','baseline_std','ae_threshold','name')},
        'scaler_mean0': float(bundle['scaler'].mean_[0]),
        'scaler_scale0': float(bundle['scaler'].scale_[0]),
        'baseline_stats': stats(baseline),
        'rolling_stats': stats(rolling),
        'ml_live_stats': stats(X_ml),
        'q_stats': stats(X_q),
        'z_baseline_vs_ml': zscore_compare(baseline, X_ml) if X_ml.size else None,
        'z_baseline_vs_q': zscore_compare(baseline, X_q) if X_q.size else None,
        'baseline_if_scores': {
            'n': len(b_scores),
            'mean': round(float(np.mean(b_scores)),4) if b_scores else None,
            'frac_ge_0_7': round(float(np.mean([s>=0.7 for s in b_scores])),4) if b_scores else None,
            'frac_ge_0_5': round(float(np.mean([s>=0.5 for s in b_scores])),4) if b_scores else None,
        },
        'ml_if_scores': {
            'n': len(ml_scores),
            'scores': [round(s,4) for s in ml_scores[:20]],
            'mean': round(float(np.mean(ml_scores)),4) if ml_scores else None,
            'frac_ge_0_7': round(float(np.mean([s>=0.7 for s in ml_scores])),4) if ml_scores else None,
        },
        'ml_full_score_sample': full_score_rows(X_ml[:12]) if X_ml.size else [],
        'recent_windows': [{
            'ts': w.get('ts'), 'reason': w.get('reason'), 'score': w.get('score'),
            'trust': w.get('trust'), 'packets': w.get('packets'),
            'ae_suppressed': w.get('ae_suppressed'),
            'feat0': (w.get('features') or [None])[0],
            'feat2_duration': (w.get('features') or [None,None,None])[2],
            'feat3_mean_iat': (w.get('features') or [None]*4)[3],
            'feat7_mean_size': (w.get('features') or [None]*8)[7],
        } for w in list(reversed(wins))[-15:]],
    }

    # Per-feature contribution: which features drive high IF scores for live ml
    if X_ml.size and baseline.size:
        # distance of each live window's scaled vector from baseline scaled cloud
        Xs_b = bundle['scaler'].transform(baseline)
        Xs_l = bundle['scaler'].transform(X_ml)
        # mean abs z of live vs baseline in scaled space
        mu, sd = Xs_b.mean(0), Xs_b.std(0)
        sd = np.where(sd < 1e-9, 1.0, sd)
        live_z = np.abs((Xs_l - mu) / sd)
        info['scaled_live_mean_abs_z'] = [round(float(x),3) for x in live_z.mean(0)]
        info['scaled_worst'] = FEATURE_NAMES[int(live_z.mean(0).argmax())]
        # correlate IF score with each raw feature
        cors = []
        for i, name in enumerate(FEATURE_NAMES):
            if np.std(X_ml[:,i]) < 1e-12 or np.std(ml_scores) < 1e-12:
                cors.append((name, None))
            else:
                c = float(np.corrcoef(X_ml[:,i], ml_scores)[0,1])
                cors.append((name, round(c,3)))
        info['corr_feat_vs_if'] = cors

    out['devices'][ip] = info

print(json.dumps(out, default=str))
"""


def main():
    raw = subprocess.check_output(
        ["docker", "exec", "-i", "trustedge-lab-firewall", "python3", "-c", SCRIPT],
        text=True,
        stderr=subprocess.STDOUT,
    )
    data = json.loads(raw)
    out = Path("/tmp/te-rootcause.json")
    out.write_text(json.dumps(data, indent=2))
    print("wrote", out)

    for ip, d in data["devices"].items():
        print("\n====", ip, d["name"], d["type"], "rate", d["rate"], "tier", d["tier"], "trust", d["trust"])
        print("  has_ae", d["has_ae"], "sha", d["model_sha256"][:16], "...")
        z = d.get("z_baseline_vs_ml") or {}
        print("  pkt baseline mean/max", z.get("pkt_base_mean"), z.get("pkt_base_max"),
              "live mean/max", z.get("pkt_live_mean"), z.get("pkt_live_max"),
              "worst", z.get("worst_feat"), z.get("worst_z"))
        print("  baseline IF", d["baseline_if_scores"], "ml IF", {k: d["ml_if_scores"].get(k) for k in ("n","mean","frac_ge_0_7")})
        print("  scaled_worst", d.get("scaled_worst"), d.get("scaled_live_mean_abs_z"))
        print("  corr", d.get("corr_feat_vs_if"))
        for w in d["recent_windows"][-6:]:
            print("   ", w)


if __name__ == "__main__":
    main()
