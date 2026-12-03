#!/usr/bin/env python3
"""Live verify 5s window consistency against the running lab API / PG-backed state.

Read-mostly: prints a PASS/FAIL matrix. Optional --rebaseline-unverified releases
and rebaselines only devices that fail verification (never wipes volumes).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request

BASE = os.environ.get('TRUSTEDGE_LAB_URL', 'http://127.0.0.1:8080').rstrip('/')
TOKEN = os.environ['TRUSTEDGE_API_TOKEN']
LAB_IPS = [
    '172.20.0.10',
    '172.20.0.11',
    '172.20.0.12',
    '172.20.0.13',
    '172.20.0.14',
]
EXPECTED = 5


def api(path, method='GET', body=None, auth=None):
    data = None if body is None else json.dumps(body).encode()
    headers = {'Authorization': auth or f'Bearer {TOKEN}'}
    if data is not None:
        headers['Content-Type'] = 'application/json'
    req = urllib.request.Request(BASE + path, data=data, method=method, headers=headers)
    with urllib.request.urlopen(req, timeout=20) as resp:
        raw = resp.read().decode()
        return resp.status, json.loads(raw) if raw else {}


def device_map(status):
    return {d['ip']: d for d in status.get('devices', []) if d.get('ip') in LAB_IPS}


def window_seconds_values(ip, limit=80):
    _code, rows = api(f'/devices/{ip}/history?limit={limit}')
    if not isinstance(rows, list):
        rows = rows.get('data') or rows.get('windows') or []
    return rows


def verify_device(d, rows, generation):
    issues = []
    learning = bool(d.get('learning'))
    baseline_len = len(d.get('baseline') or [])
    info = d.get('model_info') or {}
    model_ws = info.get('window_seconds')
    if learning:
        issues.append('still learning')
    if baseline_len < 50 and not learning:
        # baseline vectors may be retained at 50 after train; treat model_info as source of truth
        pass
    if not info.get('isolation_forest'):
        issues.append('model missing')
    if model_ws != EXPECTED:
        issues.append(f'model_info.window_seconds={model_ws!r} (want {EXPECTED})')

    gen_rows = [r for r in rows if r.get('generation') == generation]
    # Prefer current generation; fall back to recent rows if generation absent.
    sample = gen_rows or rows
    learning_rows = [r for r in sample if r.get('reason') == 'learning']
    scoring_rows = [
        r for r in sample
        if r.get('reason') in ('ml', 'insufficient_packets', None)
        and not r.get('hard')
        and r.get('seconds') is not None
    ]
    attackish = [r for r in sample if r.get('hard') or (r.get('reason') or '').startswith('SYN')]

    def seconds_set(rs):
        return sorted({int(r['seconds']) for r in rs if r.get('seconds') is not None})

    learn_secs = seconds_set(learning_rows[-60:])
    score_secs = seconds_set(scoring_rows[:30])
    if learn_secs and learn_secs != [EXPECTED]:
        issues.append(f'learning window seconds={learn_secs}')
    if score_secs and score_secs != [EXPECTED]:
        issues.append(f'scoring window seconds={score_secs}')
    if not learning and model_ws == EXPECTED and not score_secs and not learn_secs:
        # No recent windows — still flag as unverified cadence evidence
        issues.append('no recent windows with seconds field')
    return {
        'ip': d['ip'],
        'name': d.get('name'),
        'learning': learning,
        'tier': f"{d.get('desired_tier')}/{d.get('applied_tier')}",
        'generation': generation,
        'baseline_windows': min(baseline_len, 50) if not learning else baseline_len,
        'model_window_seconds': model_ws,
        'learning_seconds': learn_secs,
        'scoring_seconds': score_secs,
        'attack_seconds': seconds_set(attackish[:10]),
        'ok': not issues,
        'issues': issues,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--rebaseline-unverified', action='store_true')
    parser.add_argument('--wait-learning', action='store_true',
                        help='after rebaseline, wait until all lab devices finish learning')
    args = parser.parse_args()

    code, status = api('/status')
    if code != 200:
        print('FAIL: /status', code, status)
        return 2
    print('window_seconds(status)=', status.get('window_seconds'))
    print('ready=', status.get('ready'), 'mode=', status.get('mode'))
    devices = device_map(status)
    if len(devices) != 5:
        print('FAIL: expected 5 lab devices, found', sorted(devices))
        return 2

    reports = []
    for ip in LAB_IPS:
        d = devices[ip]
        rows = window_seconds_values(ip)
        reports.append(verify_device(d, rows, d.get('generation')))

    print('\n=== VERIFICATION ===')
    for r in reports:
        mark = 'PASS' if r['ok'] else 'FAIL'
        print(f"{mark} {r['ip']} {r['name']}: learn={r['learning']} tier={r['tier']} "
              f"gen={r['generation']} model_ws={r['model_window_seconds']} "
              f"score_secs={r['scoring_seconds']} learn_secs={r['learning_seconds']} "
              f"issues={r['issues']}")

    bad = [r for r in reports if not r['ok']]
    if args.rebaseline_unverified and bad:
        print('\n=== REBASELINE UNVERIFIED ===')
        for r in bad:
            ip = r['ip']
            print('release+rebaseline', ip)
            try:
                api(f'/devices/{ip}/release', 'POST', {'reason': 'window_seconds verification repair'})
            except urllib.error.HTTPError as exc:
                print('  release http', exc.code)
            api(f'/devices/{ip}/rebaseline', 'POST', {})
        if args.wait_learning:
            print('waiting for learning completion @ 5s (~5+ min)…')
            deadline = time.time() + 900
            while time.time() < deadline:
                _c, st = api('/status')
                labs = [d for d in st.get('devices', []) if d['ip'] in LAB_IPS]
                learning = [d['ip'] for d in labs if d.get('learning')]
                print('  learning=', learning or 'none',
                      'models=', [(d['ip'], (d.get('model_info') or {}).get('window_seconds')) for d in labs])
                if not learning and all(
                        (d.get('model_info') or {}).get('window_seconds') == EXPECTED for d in labs):
                    print('LEARNING_COMPLETE')
                    break
                time.sleep(15)
            else:
                print('LEARNING_TIMEOUT')
                return 3
            bad = []  # fall through to re-verify below via second status pull
            _c, status = api('/status')
            devices = device_map(status)
            reports = []
            for ip in LAB_IPS:
                d = devices[ip]
                rows = window_seconds_values(ip)
                reports.append(verify_device(d, rows, d.get('generation')))
            print('\n=== RE-VERIFICATION ===')
            for r in reports:
                mark = 'PASS' if r['ok'] else 'FAIL'
                print(f"{mark} {r['ip']}: model_ws={r['model_window_seconds']} "
                      f"score_secs={r['scoring_seconds']} issues={r['issues']}")
            bad = [r for r in reports if not r['ok']]
        return 1 if bad else 0

    return 0 if not bad else 1


if __name__ == '__main__':
    raise SystemExit(main())
