#!/usr/bin/env python3
"""Live Docker lab recovery validation (attack .10 → lift → TRUSTED).

Uses real Phase-1 / native APIs only. Writes evidence JSON to /tmp.
"""
from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

BASE = os.environ.get('TRUSTEDGE_LAB_URL', 'http://127.0.0.1:5001').rstrip('/')
TOKEN = os.environ['TRUSTEDGE_API_TOKEN']
ADMIN_PASSWORD = os.environ['TRUSTEDGE_ADMIN_PASSWORD']
TARGET = '172.20.0.10'
PEERS = ['172.20.0.11', '172.20.0.12', '172.20.0.13', '172.20.0.14']
OUT = os.environ.get('TE_RECOVERY_EVIDENCE', '/tmp/te_live_recovery_fix.json')


def utc() -> str:
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def req(method: str, path: str, body=None, headers=None, timeout=30):
    data = None
    hdrs = dict(headers or {})
    if body is not None:
        data = json.dumps(body).encode()
        hdrs.setdefault('Content-Type', 'application/json')
    r = urllib.request.Request(BASE + path, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            raw = resp.read()
            payload = json.loads(raw.decode() or 'null')
            return resp.status, payload
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            payload = json.loads(raw.decode() or 'null')
        except Exception:
            payload = {'raw': raw.decode(errors='replace')}
        return e.code, payload


def native(method, path, body=None):
    return req(method, path, body, {'Authorization': f'Bearer {TOKEN}'})


def p1(method, path, jwt, body=None):
    return req(method, path, body, {'Authorization': f'Bearer {jwt}'})


def snap_devices(status):
    out = {}
    for d in status.get('devices') or []:
        out[d['ip']] = {
            'name': d.get('name'),
            'learning': d.get('learning'),
            'desired_tier': d.get('desired_tier'),
            'applied_tier': d.get('applied_tier'),
            'trust': d.get('trust'),
            'normal_streak': d.get('normal_streak'),
            'anomaly_streak': d.get('anomaly_streak'),
            'detection_windows': d.get('detection_windows'),
        }
    return out


def latest_windows(ip, limit=8):
    code, rows = native('GET', f'/devices/{ip}/history?limit={limit}')
    if code != 200:
        return {'error': code, 'body': rows}
    # history may be oldest-first or newest-first; normalize by timestamp
    if not isinstance(rows, list):
        return {'error': 'bad_shape', 'body': rows}
    ordered = sorted(rows, key=lambda r: r.get('timestamp') or '', reverse=True)
    slim = []
    for r in ordered[:limit]:
        slim.append({
            'timestamp': r.get('timestamp'),
            'packets': r.get('packets'),
            'score': r.get('score'),
            'reason': r.get('reason'),
            'hard': r.get('hard'),
            'desired_tier': r.get('desired_tier'),
            'trust': r.get('trust'),
        })
    return slim


def main():
    evidence = {'started': utc(), 'base': BASE, 'target': TARGET, 'steps': []}
    def log(step, **kw):
        entry = {'t': utc(), 'step': step, **kw}
        evidence['steps'].append(entry)
        print(json.dumps(entry), flush=True)

    # Login P1
    code, login = req('POST', '/p1/auth/login', {
        'username': 'admin', 'password': ADMIN_PASSWORD,
    })
    if code != 200 or not (login or {}).get('data', {}).get('token'):
        log('login_failed', code=code, body=login)
        json.dump(evidence, open(OUT, 'w'), indent=2)
        return 1
    jwt = login['data']['token']
    log('login_ok')

    # Ensure peers not quarantined (operator release only — allowed prep)
    code, status = native('GET', '/status')
    devices = snap_devices(status if code == 200 else {})
    for ip, d in devices.items():
        if d.get('desired_tier') == 'QUARANTINE':
            c, body = native('POST', f'/devices/{ip}/release', {'reason': 'prep for recovery validation'})
            log('prep_release', ip=ip, code=c, body=body)

    # Wait until learning complete for all five
    deadline = time.time() + 600
    while time.time() < deadline:
        code, status = native('GET', '/status')
        devices = snap_devices(status if code == 200 else {})
        labs = [devices.get(ip) for ip in [TARGET] + PEERS]
        if all(labs) and all(d and d.get('learning') is False for d in labs):
            log('learning_complete', devices=devices)
            break
        log('waiting_learning', devices={ip: (devices.get(ip) or {}).get('learning') for ip in [TARGET]+PEERS})
        time.sleep(5)
    else:
        log('learning_timeout', devices=devices)
        json.dump(evidence, open(OUT, 'w'), indent=2)
        return 2

    peer_before = {ip: devices[ip] for ip in PEERS if ip in devices}

    # Attack only .10
    code, body = p1('POST', f'/p1/devices/{TARGET}/attack', jwt, {'type': 'syn_flood'})
    log('attack_start', code=code, body=body)
    time.sleep(2)
    code, status = native('GET', '/status')
    devices = snap_devices(status)
    log('after_attack', devices=devices, windows=latest_windows(TARGET, 5))
    if devices.get(TARGET, {}).get('desired_tier') != 'QUARANTINE':
        log('fail_target_not_quarantined')
        json.dump(evidence, open(OUT, 'w'), indent=2)
        return 3
    peer_q = [ip for ip in PEERS if devices.get(ip, {}).get('desired_tier') == 'QUARANTINE'
              and peer_before.get(ip, {}).get('desired_tier') != 'QUARANTINE']
    log('peer_isolation_after_attack', newly_quarantined=peer_q)

    # Stop attack — must remain Q
    code, body = p1('DELETE', f'/p1/devices/{TARGET}/attack', jwt)
    log('attack_stop', code=code, body=body)
    time.sleep(3)
    code, status = native('GET', '/status')
    devices = snap_devices(status)
    log('after_stop', target=devices.get(TARGET), windows=latest_windows(TARGET, 5))
    if devices.get(TARGET, {}).get('desired_tier') != 'QUARANTINE':
        log('fail_auto_released')
        json.dump(evidence, open(OUT, 'w'), indent=2)
        return 4

    # Explicit lift
    code, body = p1('POST', f'/p1/devices/{TARGET}/lift-quarantine', jwt, {'reason': 'live recovery validation'})
    if code >= 400:
        # native fallback
        code, body = native('POST', f'/devices/{TARGET}/release', {'reason': 'live recovery validation'})
    log('lift', code=code, body=body)
    time.sleep(2)
    code, status = native('GET', '/status')
    devices = snap_devices(status)
    t = devices.get(TARGET) or {}
    log('after_lift', target=t, windows=latest_windows(TARGET, 5))
    if t.get('desired_tier') != 'CAUTIOUS' or int(t.get('normal_streak') or 0) != 0:
        log('fail_lift_state', target=t)
        json.dump(evidence, open(OUT, 'w'), indent=2)
        return 5

    # Recovery poll — need normal_streak → 10 and TRUSTED
    peer_at_lift = {ip: devices[ip] for ip in PEERS if ip in devices}
    streak_timeline = []
    recovery_deadline = time.time() + 420  # ~14 min with 5s windows; expect ~50-90s if clean
    last_ns = -1
    while time.time() < recovery_deadline:
        code, status = native('GET', '/status')
        devices = snap_devices(status)
        t = devices.get(TARGET) or {}
        ns = int(t.get('normal_streak') or 0)
        wins = latest_windows(TARGET, 6)
        if ns != last_ns or t.get('desired_tier') == 'TRUSTED':
            entry = {
                't': utc(),
                'desired_tier': t.get('desired_tier'),
                'applied_tier': t.get('applied_tier'),
                'trust': t.get('trust'),
                'normal_streak': ns,
                'anomaly_streak': t.get('anomaly_streak'),
                'latest_windows': wins,
            }
            streak_timeline.append(entry)
            log('recovery_poll', **{k: entry[k] for k in entry if k != 'latest_windows'},
                latest_scores=[(w.get('timestamp'), w.get('score'), w.get('reason'), w.get('packets')) for w in wins[:4]])
            last_ns = ns
        if t.get('desired_tier') == 'TRUSTED' and ns == 0:
            # After upgrade, streak resets to 0
            log('recovered_trusted', target=t)
            break
        if t.get('desired_tier') == 'TRUSTED':
            log('recovered_trusted', target=t)
            break
        if t.get('desired_tier') == 'QUARANTINE':
            log('fail_requarantined', target=t, windows=wins)
            evidence['streak_timeline'] = streak_timeline
            json.dump(evidence, open(OUT, 'w'), indent=2)
            return 6
        time.sleep(3)
    else:
        log('recovery_timeout', target=devices.get(TARGET), windows=latest_windows(TARGET, 10))
        evidence['streak_timeline'] = streak_timeline
        json.dump(evidence, open(OUT, 'w'), indent=2)
        return 7

    code, status = native('GET', '/status')
    devices = snap_devices(status)
    peer_after = {ip: devices[ip] for ip in PEERS if ip in devices}
    peer_delta = {}
    for ip in PEERS:
        a, b = peer_at_lift.get(ip, {}), peer_after.get(ip, {})
        peer_delta[ip] = {
            'tier_before': a.get('desired_tier'),
            'tier_after': b.get('desired_tier'),
            'ns_before': a.get('normal_streak'),
            'ns_after': b.get('normal_streak'),
            'trust_before': a.get('trust'),
            'trust_after': b.get('trust'),
            'changed_to_q': a.get('desired_tier') != 'QUARANTINE' and b.get('desired_tier') == 'QUARANTINE',
        }
    log('final', target=devices.get(TARGET), peer_delta=peer_delta)
    evidence['streak_timeline'] = streak_timeline
    evidence['final_devices'] = devices
    evidence['peer_delta'] = peer_delta
    evidence['finished'] = utc()
    json.dump(evidence, open(OUT, 'w'), indent=2)
    print('WROTE', OUT, flush=True)
    ok = devices.get(TARGET, {}).get('desired_tier') == 'TRUSTED'
    return 0 if ok else 8


if __name__ == '__main__':
    sys.exit(main())
