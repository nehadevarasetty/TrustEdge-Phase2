#!/usr/bin/env python3
import json
import sqlite3
import subprocess
from pathlib import Path

out = subprocess.check_output(
    [
        "docker",
        "exec",
        "trustedge-lab-firewall",
        "python3",
        "-c",
        "import json,sqlite3; c=sqlite3.connect('/var/lib/trustedge/lab.sqlite');"
        "st=json.loads(c.execute(\"select state from devices where ip='172.20.0.10'\").fetchone()[0]);"
        "print(json.dumps({'baseline':st['baseline'],'name':st['name'],'type':st['device_type'],'rate':st['rate'],"
        "'epoch':st['epoch'],'generation':st['generation'],'model_contamination':st.get('model_contamination')}))",
    ],
    text=True,
)
Path("/tmp/laptop_baseline.json").write_text(out)
print("wrote", len(out), "bytes")
