import json
import os
import shutil
import sqlite3

import numpy as np

shutil.copy2("/data/lab.sqlite", "/tmp/t.sqlite")
for e in ("-wal", "-shm"):
    p = "/data/lab.sqlite" + e
    if os.path.exists(p):
        shutil.copy2(p, "/tmp/t.sqlite" + e)
c = sqlite3.connect("/tmp/t.sqlite")
rows = c.execute(
    "select ts,detail from windows where ip=? order by id", ("172.20.0.10",)
).fetchall()
ml = []
for ts, d in rows:
    w = json.loads(d)
    if w.get("reason") == "ml" and w.get("score") is not None:
        ml.append(
            (
                ts,
                float(w["score"]),
                w.get("packets"),
                w.get("bytes"),
                w.get("ae_suppressed"),
            )
        )
print("ml_n", len(ml))
for i in range(0, len(ml), 20):
    chunk = ml[i : i + 20]
    scores = [x[1] for x in chunk]
    pkts = [x[2] for x in chunk]
    print(
        f"windows {i+1}-{i+len(chunk)} {chunk[0][0]}..{chunk[-1][0]} "
        f"score_mean={np.mean(scores):.3f} frac>=0.5={np.mean([s>=0.5 for s in scores]):.2f} "
        f"frac>=0.7={np.mean([s>=0.7 for s in scores]):.2f} frac1={np.mean([s>=0.999 for s in scores]):.2f} "
        f"pkts_mean={np.mean(pkts):.1f}"
    )
pk = np.array([x[2] for x in ml], float)
sc = np.array([x[1] for x in ml], float)
print("corr(packets,score)", round(float(np.corrcoef(pk, sc)[0, 1]), 4))
print("corr(bytes,score)", round(float(np.corrcoef(np.array([x[3] for x in ml], float), sc)[0, 1]), 4))
st = json.loads(c.execute("select state from devices where ip=?", ("172.20.0.10",)).fetchone()[0])
B = np.array(st["baseline"], float)
print(
    "baseline packets mean/std/min/max",
    B[:, 0].mean(),
    B[:, 0].std(),
    B[:, 0].min(),
    B[:, 0].max(),
)
print("early30 ml packets", np.mean([x[2] for x in ml[:30]]))
print("late30 ml packets", np.mean([x[2] for x in ml[-30:]]))
