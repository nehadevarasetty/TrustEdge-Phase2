#!/usr/bin/env python3
"""Sustained Pi resource profile for TrustEdge acceptance (runs on Pi)."""
from __future__ import annotations

import json
import subprocess
import time


def sh(cmd: str, timeout: int = 30) -> str:
    return subprocess.check_output(
        cmd, shell=True, text=True, stderr=subprocess.STDOUT, timeout=timeout
    )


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
        timeout=30,
    ).strip()


def sample() -> dict:
    row: dict = {"t": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    row["load"] = open("/proc/loadavg").read().strip()
    row["mem"] = sh("free -b")
    row["proc_stat_cpu"] = open("/proc/stat").readline().strip()
    try:
        row["mpstat"] = sh("mpstat -P ALL 1 1")
    except Exception as exc:
        row["mpstat"] = f"unavailable:{exc}"
    row["docker"] = sh(
        "docker stats --no-stream --format "
        "'{{.Name}}|{{.CPUPerc}}|{{.MemUsage}}|{{.MemPerc}}|{{.NetIO}}|{{.BlockIO}}'"
    )
    row["ps"] = sh("ps aux --sort=-%cpu | head -30")
    pid = sh("docker inspect -f '{{.State.Pid}}' trustedge-lab-firewall").strip()
    row["fw_host_pid"] = pid
    row["fw_threads"] = sh(f"ls /proc/{pid}/task | wc -l").strip()
    row["fw_status"] = sh(
        f"grep -E 'Name|Threads|VmRSS|VmSize|State|voluntary' /proc/{pid}/status"
    )
    try:
        row["fw_top_h"] = sh(f"top -b -n1 -H -p {pid} | head -35")
    except Exception as exc:
        row["fw_top_h"] = str(exc)
    # Inside-container process tree
    try:
        row["fw_in_ps"] = sh(
            "docker exec trustedge-lab-firewall ps aux --sort=-%cpu 2>/dev/null | head -20"
            " || docker exec trustedge-lab-firewall sh -c 'ls /proc | head'"
        )
    except Exception as exc:
        row["fw_in_ps"] = str(exc)
    try:
        row["fw_py_threads"] = sh(
            "docker exec trustedge-lab-firewall python3 -c \""
            "import threading,os; "
            "print('threads',threading.active_count()); "
            "print('names',[t.name for t in threading.enumerate()]); "
            "print('pid',os.getpid())"
            "\""
        )
    except Exception as exc:
        row["fw_py_threads"] = str(exc)
    row["netdev"] = open("/proc/net/dev").read()
    try:
        row["pg"] = psql(
            "SELECT count(*) FILTER (WHERE state='active'), "
            "count(*) FILTER (WHERE state='idle'), "
            "count(*) FILTER (WHERE state='idle in transaction'), "
            "coalesce(max(extract(epoch from now()-xact_start)) "
            "FILTER (WHERE state='idle in transaction'),0) "
            "FROM pg_stat_activity WHERE datname='trustedge';"
        )
    except Exception as exc:
        row["pg"] = str(exc)
    try:
        row["disk"] = sh("df -B1 / | tail -1")
    except Exception as exc:
        row["disk"] = str(exc)
    return row


def main() -> None:
    n = int(open("/tmp/pi_resource_n.txt").read().strip()) if False else 10
    interval = 20
    samples = []
    for i in range(n):
        row = sample()
        samples.append(row)
        print(
            f"sample {i+1}/{n} {row['t']} load={row['load'].split()[0]} "
            f"fw_threads={row['fw_threads']}"
        )
        # print firewall/postgres docker lines
        for line in row["docker"].splitlines():
            if any(x in line for x in ("firewall", "postgres", "printer", "laptop")):
                print(" ", line)
        if i < n - 1:
            time.sleep(interval)
    path = "/tmp/pi_resource_samples.json"
    with open(path, "w") as f:
        json.dump(samples, f, indent=2)
    print("WROTE", path, "n=", len(samples))

    # Summary
    def cpu_of(name: str):
        vals = []
        for s in samples:
            for line in s["docker"].splitlines():
                if name in line:
                    try:
                        vals.append(float(line.split("|")[1].replace("%", "")))
                    except Exception:
                        pass
        return vals

    for name in ("firewall", "postgres"):
        vals = cpu_of(name)
        if vals:
            print(
                f"{name}_cpu avg={sum(vals)/len(vals):.1f}% "
                f"min={min(vals):.1f}% max={max(vals):.1f}%"
            )
    rss = []
    for s in samples:
        for line in s["fw_status"].splitlines():
            if line.startswith("VmRSS:"):
                rss.append(int(line.split()[1]))
    if rss:
        print(f"fw_VmRSS_kB first={rss[0]} last={rss[-1]} delta={rss[-1]-rss[0]}")


if __name__ == "__main__":
    main()
