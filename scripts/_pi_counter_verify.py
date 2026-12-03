#!/usr/bin/env python3
"""Compare retained-window classification counts vs API for Docker devices."""
import json
import os
import urllib.request

from sqlalchemy import create_engine, text
from trustedge.window_counts import count_from_rows

url = os.environ['TRUSTEDGE_DATABASE_URL']
eng = create_engine(url)

admin = os.environ['TRUSTEDGE_ADMIN_PASSWORD']
tok = json.load(urllib.request.urlopen(urllib.request.Request(
    'http://127.0.0.1:8080/p1/auth/login',
    data=json.dumps({'username': 'admin', 'password': admin}).encode(),
    headers={'Content-Type': 'application/json'},
)))['data']['token']


def api(ip):
    req = urllib.request.Request(
        f'http://127.0.0.1:8080/p1/devices/{ip}',
        headers={'Authorization': f'Bearer {tok}'},
    )
    return json.load(urllib.request.urlopen(req))['data']


with eng.connect() as conn:
    for ip in ['172.20.0.14', '172.20.0.11', '172.20.0.10', '172.20.0.12']:
        rows = conn.execute(
            text('SELECT detail FROM feature_windows WHERE ip=:ip ORDER BY id'),
            {'ip': ip},
        ).mappings().all()
        dicts = []
        for r in rows:
            d = r['detail']
            if not isinstance(d, dict):
                d = json.loads(d)
            dicts.append(d)
        c = count_from_rows(dicts)
        d = api(ip)
        match = (
            c['normal_windows'] == d.get('normal_windows_total')
            and c['bad_windows'] == d.get('bad_windows_total')
        )
        print(
            f"{ip} rows={len(dicts)} DB={c['normal_windows']}/{c['bad_windows']} "
            f"API={d.get('normal_windows_total')}/{d.get('bad_windows_total')} match={match}"
        )

for ip in ['192.168.10.79', '192.168.10.120', '192.168.10.1']:
    d = api(ip)
    print(
        f"PHYS {ip} N={d.get('normal_windows_total')} B={d.get('bad_windows_total')} "
        f"tier={d.get('tier')} life={d.get('lifecycle')} infra={d.get('infrastructure')}"
    )

# Poll twice — counters must not increase from API polling alone.
a = api('172.20.0.14')
b = api('172.20.0.14')
print(
    'POLL_STABLE',
    a.get('normal_windows_total') == b.get('normal_windows_total')
    and a.get('bad_windows_total') == b.get('bad_windows_total'),
    a.get('normal_windows_total'),
    a.get('bad_windows_total'),
)
