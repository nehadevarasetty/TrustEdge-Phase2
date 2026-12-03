#!/usr/bin/env python3
import sqlite3
import subprocess
import sys

sys.path.insert(0, '/opt/trustedge-phase1-integration')
from physical_phase1.window_counts import count_physical_windows

subprocess.check_call([
    'docker', 'run', '--rm',
    '-v', '/var/lib/trustedge:/v',
    '-v', '/tmp:/out',
    'alpine:3.20', 'cp', '/v/physical-phase1.sqlite', '/out/phys_ro.sqlite',
])
conn = sqlite3.connect('file:/tmp/phys_ro.sqlite?mode=ro', uri=True)
conn.row_factory = sqlite3.Row
for row in conn.execute('SELECT DISTINCT mac FROM windows'):
    mac = row['mac']
    wins = [dict(r) for r in conn.execute(
        'SELECT state, reason, score, packet_count FROM windows WHERE mac=?',
        (mac,),
    )]
    c = count_physical_windows(wins)
    print(f"PHYS_DB {mac} windows={len(wins)} N={c['normal_windows']} B={c['bad_windows']}")
