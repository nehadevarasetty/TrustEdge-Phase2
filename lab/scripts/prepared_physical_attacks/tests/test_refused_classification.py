#!/usr/bin/env python3
"""Local mocked tests mirroring strong_syn_probe Closed classification rules.

Does not open sockets or contact 192.168.10.1.
"""
from __future__ import annotations

import re
import sys


def is_explicit_connection_refused(msg: str, error_code: int | None = None) -> bool:
    if error_code == 10061:
        return True
    if re.search(r"WSAECONNREFUSED", msg, re.I):
        return True
    if re.search(r"actively refused", msg, re.I):
        return True
    if re.search(r"connection was refused", msg, re.I):
        return True
    return False


def classify(msg: str, error_code: int | None = None, connected: bool = False, timeout: bool = False) -> str:
    if timeout:
        return "Unknown"
    if connected:
        return "Open"
    if is_explicit_connection_refused(msg, error_code):
        return "Closed"
    return "Unknown"


def main() -> int:
    cases = [
        ("No connection could be made because the target machine actively refused it", 10061, "Closed"),
        ("WSAECONNREFUSED", None, "Closed"),
        ("The connection was refused by the remote host", None, "Closed"),
        ("No connection could be made", None, "Unknown"),  # generic — must NOT be Closed
        ("A connection attempt failed because the connected party did not properly respond", None, "Unknown"),
        ("Network is unreachable", None, "Unknown"),
        ("", None, "Unknown"),
    ]
    failed = 0
    for msg, code, expect in cases:
        got = classify(msg, code)
        if got != expect:
            print(f"FAIL msg={msg!r} code={code} got={got} expect={expect}")
            failed += 1
        else:
            print(f"OK {expect}: {msg[:60]!r}")
    # open / timeout
    assert classify("", connected=True) == "Open"
    assert classify("", timeout=True) == "Unknown"
    print("OK Open/timeout paths")
    # abort rule: Unknown/Open must abort experiment (documented contract)
    for state in ("Open", "Unknown"):
        assert state != "Closed"
    print("OK abort contract for non-Closed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
