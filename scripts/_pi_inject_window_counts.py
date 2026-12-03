#!/usr/bin/env python3
"""Inject window_counts + pg_storage method inside trustedge-lab-firewall."""
from pathlib import Path
import re
import shutil

WC_SRC = Path('/tmp/dash_repair/window_counts.py')
targets = [
    Path('/usr/local/lib/python3.11/site-packages/trustedge/window_counts.py'),
    Path('/opt/trustedge/trustedge/window_counts.py'),
]
text = WC_SRC.read_text()
for t in targets:
    t.parent.mkdir(parents=True, exist_ok=True)
    t.write_text(text)
    print('wrote', t)

pg_paths = [
    Path('/usr/local/lib/python3.11/site-packages/trustedge/db/pg_storage.py'),
    Path('/opt/trustedge/trustedge/db/pg_storage.py'),
]
method = '''
    def window_classification_counts(self, ip):
        """Cumulative normal/bad counts from retained windows (not streaks)."""
        from trustedge.window_counts import count_from_rows
        rows = self.windows(ip, WINDOWS_PER_DEVICE)
        return count_from_rows(rows, physical=False)

'''
for p in pg_paths:
    if not p.exists():
        print('skip missing', p)
        continue
    body = p.read_text()
    if 'window_classification_counts' in body:
        print('already patched', p)
        continue
    m = re.search(r'\ndef windows\(self, ip=None, limit=300\):', body)
    if not m:
        raise SystemExit(f'windows() not found in {p}')
    rest = body[m.start() + 1:]
    nxt = re.search(r'\n    def ', rest[1:])
    if not nxt:
        raise SystemExit(f'next method not found in {p}')
    insert_at = m.start() + 1 + 1 + nxt.start()
    p.write_text(body[:insert_at] + method + body[insert_at:])
    print('patched', p)

print('verify import…')
from trustedge.window_counts import count_from_rows  # noqa: E402
from trustedge.db.pg_storage import PgStorage  # noqa: E402
assert hasattr(PgStorage, 'window_classification_counts')
print('OK', count_from_rows([{'reason': 'ml', 'score': 0.1, 'hard': False}]))
