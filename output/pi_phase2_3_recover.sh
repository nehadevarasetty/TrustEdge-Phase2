#!/bin/bash
set -euo pipefail
FW=trustedge-lab-firewall
STAGE=/opt/trustedge-p1-stage/trustedge
BACKUP_ROOT=$(cat /tmp/te-backup-root.path)

echo "BACKUP_ROOT=$BACKUP_ROOT"

echo "=== Overlay stage files into named firewall container (for start) ==="
for f in detection.py recover_baseline_if.py phase1_compat.py storage.py service.py phase1_auth.py api.py; do
  docker cp "$STAGE/$f" "$FW:/opt/trustedge/trustedge/$f"
done
docker cp "$STAGE/static/phase1.html" "$FW:/opt/trustedge/trustedge/static/phase1.html"

echo "=== Verify via bind-mount (image alone is stale) ==="
docker run --rm \
  -v "$STAGE":/opt/trustedge/trustedge:ro \
  --entrypoint python3 trustedge-lab-firewall:local -c '
from pathlib import Path
p=Path("/opt/trustedge/trustedge")
det=(p/"detection.py").read_text()
print("has_%100", "% 100" in det)
print("has_freeze", "refit on rolling traffic is disabled" in det)
print("has_recover", (p/"recover_baseline_if.py").exists())
html=(p/"static"/"phase1.html").read_text()
print("liftInFlight", "_liftInFlight" in html)
print("auth_session", "/auth/session" in html)
import sklearn
print("sklearn", sklearn.__version__)
'

echo "=== DRY-RUN on disposable /tmp copy (no live volume write) ==="
docker run --rm \
  -v lab_lab-db:/data:ro \
  -v "$STAGE":/opt/trustedge/trustedge:ro \
  -v /tmp:/tmp_host \
  --entrypoint python3 trustedge-lab-firewall:local -c '
import shutil, os
shutil.copy2("/data/lab.sqlite", "/tmp_host/lab_recover_dry.sqlite")
for ext in ("-wal","-shm"):
  p="/data/lab.sqlite"+ext
  if os.path.exists(p):
    shutil.copy2(p, "/tmp_host/lab_recover_dry.sqlite"+ext)
print("copied")
'
docker run --rm \
  -v "$STAGE":/opt/trustedge/trustedge:ro \
  -v /tmp:/tmp_host \
  --entrypoint python3 trustedge-lab-firewall:local \
  -m trustedge.recover_baseline_if \
  --database /tmp_host/lab_recover_dry.sqlite --mode live --ip 172.20.0.10

echo "=== Record pre-apply model hashes from backup ==="
sha256sum "$BACKUP_ROOT/models/"*.pkl

echo "=== APPLY recovery to LIVE volume (models.payload only) ==="
docker run --rm \
  -v lab_lab-db:/data \
  -v "$STAGE":/opt/trustedge/trustedge:ro \
  --entrypoint python3 trustedge-lab-firewall:local \
  -m trustedge.recover_baseline_if \
  --database /data/lab.sqlite --mode live --ip 172.20.0.10 \
  --apply --i-understand-this-mutates-models-table

echo "=== POST-APPLY verification ==="
docker run --rm \
  -v lab_lab-db:/data:ro \
  -v "$BACKUP_ROOT":/bak:ro \
  -v "$STAGE":/opt/trustedge/trustedge:ro \
  --entrypoint python3 trustedge-lab-firewall:local -c '
import hashlib, json, os, pickle, shutil, sqlite3
import numpy as np
from trustedge.detection import isolation_score

# consistent read via backup API to temp
import tempfile
td=tempfile.mkdtemp()
dst=os.path.join(td,"lab.sqlite")
src=sqlite3.connect("/data/lab.sqlite")
dstc=sqlite3.connect(dst)
with dstc:
    src.backup(dstc)
src.close(); dstc.close()
con=sqlite3.connect(dst)
# laptop new blob
blob=con.execute("select payload from models where ip=?", ("172.20.0.10",)).fetchone()[0]
open("/tmp/laptop_new.pkl","wb").write(blob)  # may fail if /tmp not writable in container — use print only
h=hashlib.sha256(blob).hexdigest()
print("laptop_new_sha256", h)
bak=open("/bak/models/172.20.0.10.pkl","rb").read()
print("laptop_changed", blob != bak)
print("laptop_old_sha256", hashlib.sha256(bak).hexdigest())
b=pickle.loads(blob)
print("has_ae", "ae_model" in b)
print("identity", b.get("identity"))
d=json.loads(con.execute("select state from devices where ip=?", ("172.20.0.10",)).fetchone()[0])
print("device_gen", d["generation"], "tier", d["desired_tier"], "trust", d["trust"], "baseline_n", len(d["baseline"]))
print("identity_match", b.get("identity")==(d["epoch"], d["generation"]))
scores=[isolation_score(b,row) for row in d["baseline"]]
arr=np.asarray(scores,float)
print("baseline_rescore min", float(arr.min()), "max", float(arr.max()), "mean", float(arr.mean()),
      "pct>=0.5", float(100*np.mean(arr>=0.5)), "pct>=0.7", float(100*np.mean(arr>=0.7)))
# other blobs unchanged
for ip in ["172.20.0.11","172.20.0.12","172.20.0.13","172.20.0.14"]:
    cur=con.execute("select payload from models where ip=?", (ip,)).fetchone()[0]
    old=open(f"/bak/models/{ip}.pkl","rb").read()
    print(ip, "unchanged", cur==old, "sha", hashlib.sha256(cur).hexdigest())
# all still Q
for ip, state in con.execute("select ip,state from devices order by ip"):
    d=json.loads(state)
    print("tier", ip, d["desired_tier"], d["trust"])
'
