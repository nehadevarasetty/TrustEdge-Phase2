#!/usr/bin/env python3
"""Fixture tests for monitor fail-closed evaluator/enforcement logic.

Uses isolated temp state JSON only — never live Pi files.
"""
from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path


HEALTHY = {"running"}


def evaluate_preflight(st: dict, marker_exists: bool = False) -> list[str]:
    fails: list[str] = []
    if marker_exists:
        fails.append("marker")
    ev = st.get("evaluator_status")
    if ev not in HEALTHY:
        fails.append(f"evaluator_status={ev!r}")
    fatal = st.get("fatal_reason")
    if fatal is not None and str(fatal).strip() and str(fatal).strip().lower() not in ("none", "null"):
        fails.append("fatal_reason")
    lch = st.get("loss_channel_health")
    if lch is not True:
        fails.append("loss_channel")
    ipc = st.get("ipc_failure_counters")
    if not isinstance(ipc, dict) or "ipc_failures" not in ipc:
        fails.append("ipc_missing")
    if st.get("enforcement_live") is True:
        fails.append("enforcement_live")
    if str(st.get("enforcement_mode") or "").lower() == "live":
        fails.append("enforcement_mode_live")
    return fails


def main() -> int:
    base = {
        "evaluator_status": "running",
        "fatal_reason": None,
        "loss_channel_health": True,
        "ipc_failure_counters": {"ipc_failures": 4},
        "enforcement_live": False,
        "enforcement_mode": "armed",
    }
    assert evaluate_preflight(base) == [], evaluate_preflight(base)
    print("OK healthy running -> no fails")

    for bad in ("degraded", "starting", "unavailable", "failed", "stopped", None, ""):
        st = dict(base)
        st["evaluator_status"] = bad
        fails = evaluate_preflight(st)
        assert fails, f"expected fail for {bad!r}"
        assert any("evaluator_status" in f for f in fails)
        print(f"OK fail-closed evaluator_status={bad!r}")

    st = dict(base)
    st["fatal_reason"] = "loss_channel_overflow"
    assert "fatal_reason" in evaluate_preflight(st)
    print("OK fatal_reason fail-closed")

    st = dict(base)
    st["loss_channel_health"] = False
    assert "loss_channel" in evaluate_preflight(st)
    print("OK loss_channel fail-closed")

    st = dict(base)
    st["ipc_failure_counters"] = {}
    assert "ipc_missing" in evaluate_preflight(st)
    print("OK ipc missing fail-closed")

    st = dict(base)
    st["enforcement_live"] = True
    assert "enforcement_live" in evaluate_preflight(st)
    print("OK enforcement_live fail-closed")

    st = dict(base)
    st["enforcement_mode"] = "live"
    assert "enforcement_mode_live" in evaluate_preflight(st)
    print("OK enforcement_mode=live fail-closed")

    assert "marker" in evaluate_preflight(base, marker_exists=True)
    print("OK marker fail-closed")

    # Prove healthy path never treats degraded as OK
    assert evaluate_preflight({**base, "evaluator_status": "degraded"}) != []
    print("OK degraded never healthy")

    # Temp fixture round-trip
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "state.json"
        p.write_text(json.dumps(base))
        loaded = json.loads(p.read_text())
        assert evaluate_preflight(loaded) == []
        print("OK temp fixture load")

    # nft mutation absence contract (static scan of sibling script)
    root = Path(__file__).resolve().parents[1]
    mon = (root / "pi_preflight_and_monitor.sh").read_text()
    for bad in ("nft add element", "nft delete element", "nft flush set", "nft flush table"):
        assert bad not in mon, bad
    import re
    for m in re.finditer(r"docker run[^\n]+", mon):
        assert "--privileged" not in m.group(0), m.group(0)
    assert "--pull=never" in mon
    assert "TRUSTEDGE_LIVE=1" not in mon
    assert "lift-quarantine" not in mon
    print("OK monitor source safety contracts")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
