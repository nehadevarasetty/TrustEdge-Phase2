#!/usr/bin/env python3
"""Read-only probe of physical-phase1.sqlite (Pi commissioning helper)."""
from __future__ import annotations

import sqlite3
import sys

DB = sys.argv[1] if len(sys.argv) > 1 else "/var/lib/trustedge/physical-phase1.sqlite"
c = sqlite3.connect(f"file:{DB}?mode=ro", uri=True)
print("windows by mac/status/reason:")
for r in c.execute(
    """
    SELECT source_mac, status, coalesce(incomplete_reason, ''),
           COUNT(*), MIN(start_ts), MAX(start_ts)
    FROM windows GROUP BY 1,2,3 ORDER BY 1,2
    """
):
    print(r)
print("baseline_vectors:")
for r in c.execute("SELECT source_mac, COUNT(*) FROM baseline_vectors GROUP BY 1"):
    print(r)
print("models:")
for r in c.execute("SELECT mac, sklearn_version, created_at FROM models"):
    print(r)
print("devices:")
for r in c.execute("SELECT * FROM devices"):
    print(r)
print("recent 84:2a:")
for r in c.execute(
    """
    SELECT window_id, status, packet_count, incomplete_reason, start_ts
    FROM windows WHERE source_mac='84:2a:fd:92:ae:91'
    ORDER BY start_ts DESC LIMIT 8
    """
):
    print(r)
print("COMPLETE b0:95 first 6:")
for r in c.execute(
    """
    SELECT window_id, status, packet_count, start_ts
    FROM windows WHERE source_mac='b0:95:75:88:dd:2d' AND status='COMPLETE'
    ORDER BY start_ts ASC LIMIT 6
    """
):
    print(r)
print("COMPLETE 84:2a count:")
print(
    c.execute(
        "SELECT COUNT(*) FROM windows WHERE source_mac='84:2a:fd:92:ae:91' AND status='COMPLETE'"
    ).fetchone()
)
