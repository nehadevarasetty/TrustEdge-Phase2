#!/usr/bin/env python3
"""Physical validation + isolation + enforcement safety audit (Pi, read-only)."""
from __future__ import annotations

import json
import os
import subprocess
import urllib.request
from datetime import datetime, timezone

EXPECTED = {
    "gateway": {"ip": "192.168.10.1", "mac": "e8:03:12:06:19:dd"},
    "router": {"ip": "192.168.10.120", "mac": "b0:95:75:88:dd:2d"},
    "laptop": {"ip": "192.168.10.79", "mac": "84:2a:fd:92:ae:91"},
}


def sh(cmd: str, timeout: int = 60) -> str:
    return subprocess.check_output(
        cmd, shell=True, text=True, stderr=subprocess.STDOUT, timeout=timeout
    )


def admin_pass() -> str:
    return sh("docker exec trustedge-lab-firewall printenv TRUSTEDGE_ADMIN_PASSWORD").strip()


def login() -> str:
    req = urllib.request.Request(
        "http://127.0.0.1:5001/p1/auth/login",
        data=json.dumps({"username": "admin", "password": admin_pass()}).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    return json.load(urllib.request.urlopen(req, timeout=15))["data"]["token"]


def api(path: str, tok: str, method: str = "GET", body=None):
    data = None if body is None else json.dumps(body).encode()
    headers = {"Authorization": f"Bearer {tok}"}
    if body is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(
        f"http://127.0.0.1:5001{path}", data=data, headers=headers, method=method
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return resp.status, json.load(resp)
    except urllib.error.HTTPError as e:
        try:
            payload = json.load(e)
        except Exception:
            payload = e.read().decode()
        return e.code, payload


def psql(sql: str) -> str:
    return subprocess.check_output(
        [
            "docker",
            "exec",
            "-i",
            "trustedge-lab-postgres",
            "psql",
            "-U",
            "trustedge",
            "-d",
            "trustedge",
            "-t",
            "-A",
            "-F",
            "|",
        ],
        input=sql,
        text=True,
        timeout=60,
    ).strip()


def main() -> None:
    report: dict = {"ts": datetime.now(timezone.utc).isoformat(), "sections": {}}

    # --- Physical state files ---
    phys_state = json.load(open("/var/lib/trustedge-host/physical-phase1-state.json"))
    devices_json = json.load(open("/etc/trustedge-host/devices.json"))
    report["sections"]["physical_state_enforcement"] = {
        "enforcement_live": phys_state.get("enforcement_live"),
        "enforcement_mode": phys_state.get("enforcement_mode"),
        "enforcement": phys_state.get("enforcement"),
        "live_file_exists": os.path.exists("/var/lib/trustedge/physical-enforcement.live"),
        "armed_env": sh(
            "docker exec trustedge-lab-firewall sh -c "
            "'printenv TRUSTEDGE_PHYSICAL_ENFORCEMENT_ARMED; "
            "printenv TRUSTEDGE_PHYSICAL_ENFORCEMENT_LIVE'"
        ).strip().splitlines(),
    }

    # Physical devices from state
    phys_devs = phys_state.get("devices") or []
    if isinstance(phys_devs, dict):
        phys_devs = list(phys_devs.values())
    report["sections"]["physical_devices_state"] = phys_devs
    report["sections"]["devices_json"] = devices_json

    # SQLite physical windows if present
    sqlite_paths = [
        "/var/lib/trustedge-host/physical-phase1.sqlite",
        "/var/lib/trustedge-host/physical-phase1.sqlite/physical-phase1.sqlite",
    ]
    sqlite_info = {}
    for p in sqlite_paths:
        if os.path.isfile(p):
            try:
                sqlite_info[p] = sh(
                    f"sqlite3 '{p}' \".tables\" 2>/dev/null; "
                    f"sqlite3 '{p}' \"SELECT name FROM sqlite_master WHERE type='table';\" 2>/dev/null"
                )
            except Exception as e:
                sqlite_info[p] = str(e)
        elif os.path.isdir(p):
            sqlite_info[p] = "DIR:" + ",".join(os.listdir(p)[:20])
    report["sections"]["sqlite"] = sqlite_info

    tok = login()

    # API modes / devices
    status_code, status = api("/p1/status", tok)
    report["sections"]["api_status"] = {"http": status_code, "body": status}

    # Try mode endpoints
    mode_hits = {}
    for path in (
        "/p1/devices",
        "/p1/physical/devices",
        "/p1/mode",
        "/p1/devices?mode=docker",
        "/p1/devices?mode=physical",
        "/p1/devices?source=docker",
        "/p1/devices?source=physical",
        "/p1/overlay/devices",
        "/p1/physical",
    ):
        code, body = api(path, tok)
        # compact
        if isinstance(body, dict):
            data = body.get("data", body)
            if isinstance(data, list):
                summary = [
                    {
                        "ip": x.get("ip"),
                        "name": x.get("name"),
                        "tier": x.get("tier"),
                        "mac": x.get("mac"),
                        "trust": x.get("trust_score", x.get("trust")),
                        "source": x.get("source") or x.get("mode") or x.get("plane"),
                    }
                    for x in data[:20]
                    if isinstance(x, dict)
                ]
            elif isinstance(data, dict) and "devices" in data:
                summary = [
                    {
                        "ip": x.get("ip"),
                        "name": x.get("name"),
                        "tier": x.get("tier"),
                        "mac": x.get("mac"),
                        "trust": x.get("trust_score", x.get("trust")),
                    }
                    for x in (data.get("devices") or [])[:20]
                ]
                summary = {"keys": list(data.keys())[:30], "devices": summary}
            else:
                summary = {k: data.get(k) for k in list(data)[:25]} if isinstance(data, dict) else str(data)[:300]
        else:
            summary = str(body)[:300]
        mode_hits[path] = {"http": code, "summary": summary}
    report["sections"]["api_mode_probes"] = mode_hits

    # Docker PG devices (lab only)
    docker_devs = psql(
        "SELECT ip, name, mac, trust, applied_tier, "
        "state->>'normal_streak', state->>'anomaly_streak' "
        "FROM devices WHERE ip LIKE '172.20.%' ORDER BY ip;"
    )
    report["sections"]["docker_pg_devices"] = docker_devs.splitlines()

    # Any physical IPs in PG?
    phys_in_pg = psql(
        "SELECT ip, name, mac, trust, applied_tier FROM devices "
        "WHERE ip LIKE '192.168.10.%' OR ip LIKE '192.168.31.%' ORDER BY ip;"
    )
    report["sections"]["physical_ips_in_postgres"] = phys_in_pg.splitlines()

    # Feature windows contamination check
    fw_phys = psql(
        "SELECT count(*) FROM feature_windows WHERE ip LIKE '192.168.10.%' OR ip LIKE '192.168.31.%';"
    )
    fw_docker = psql(
        "SELECT count(*) FROM feature_windows WHERE ip LIKE '172.20.%';"
    )
    report["sections"]["feature_windows_counts"] = {
        "physical_like_ips": fw_phys,
        "docker_ips": fw_docker,
    }

    # Ping physical devices (read-only reachability)
    reach = {}
    for key, meta in EXPECTED.items():
        ip = meta["ip"]
        try:
            out = sh(f"ping -c 2 -W 1 {ip} || true")
            reach[key] = {
                "ip": ip,
                "reachable": "0% packet loss" in out or "2 received" in out or "1 received" in out,
                "snippet": "\n".join(out.splitlines()[-4:]),
            }
        except Exception as e:
            reach[key] = {"ip": ip, "error": str(e)}
    report["sections"]["reachability"] = reach

    # ARP / neigh for MAC confirmation
    try:
        report["sections"]["neigh"] = sh("ip neigh show | grep -E '192.168.10.(1|79|120)' || true")
    except Exception as e:
        report["sections"]["neigh"] = str(e)

    # nftables read-only
    nft = {}
    try:
        nft["ruleset_tables"] = sh("sudo nft list tables 2>/dev/null || nft list tables 2>/dev/null || echo NO_NFT")
    except Exception as e:
        nft["ruleset_tables"] = str(e)
    try:
        nft["trustedge_tables"] = sh(
            "sudo nft list tables 2>/dev/null | grep -i trust || true; "
            "sudo nft list table inet trustedge 2>/dev/null | head -80 || "
            "sudo nft list table bridge trustedge 2>/dev/null | head -80 || "
            "echo no_trustedge_table"
        )
    except Exception as e:
        nft["trustedge_tables"] = str(e)
    report["sections"]["nft"] = nft

    # Enforcement plan file
    plan_path = "/var/lib/trustedge-host/physical-enforcement-plan.json"
    if os.path.exists(plan_path):
        report["sections"]["enforcement_plan"] = json.load(open(plan_path))
    else:
        report["sections"]["enforcement_plan"] = None

    # systemd / restart policies
    autonomy = {}
    try:
        autonomy["docker_restart"] = sh(
            "docker inspect -f '{{.Name}} restart={{.HostConfig.RestartPolicy.Name}} "
            "health={{.State.Health.Status}}' "
            "$(docker ps -q) 2>/dev/null | head -40"
        )
    except Exception as e:
        autonomy["docker_restart"] = str(e)
    try:
        autonomy["systemd"] = sh(
            "systemctl list-units --type=service --all 2>/dev/null | "
            "grep -iE 'trustedge|docker' | head -30 || true"
        )
    except Exception as e:
        autonomy["systemd"] = str(e)
    try:
        autonomy["compose"] = sh(
            "ls -la /opt/trustedge-p1-stage/lab /opt/trustedge-phase1* 2>/dev/null | head -40"
        )
    except Exception as e:
        autonomy["compose"] = str(e)

    report["sections"]["autonomy"] = autonomy

    path = "/tmp/physical_accept_audit.json"
    with open(path, "w") as f:
        json.dump(report, f, indent=2, default=str)
    print("WROTE", path)
    # compact stdout
    print(json.dumps({
        "enforcement_live": report["sections"]["physical_state_enforcement"]["enforcement_live"],
        "enforcement_mode": report["sections"]["physical_state_enforcement"]["enforcement_mode"],
        "live_file": report["sections"]["physical_state_enforcement"]["live_file_exists"],
        "reachability": {k: v.get("reachable") for k, v in reach.items()},
        "phys_in_pg": report["sections"]["physical_ips_in_postgres"],
        "fw_counts": report["sections"]["feature_windows_counts"],
        "api_device_count": len((mode_hits.get("/p1/devices") or {}).get("summary") or [])
        if isinstance((mode_hits.get("/p1/devices") or {}).get("summary"), list) else "see_json",
    }, indent=2))


if __name__ == "__main__":
    main()
