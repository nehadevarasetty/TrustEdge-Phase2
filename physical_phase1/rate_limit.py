"""Per-device quarantine packet-rate limiting (token-bucket / nft meter).

This module defines the *policy* for QUARANTINE traffic restriction:
rate-limit by default (allow within budget, drop excess) rather than a
hard blackhole. LIVE apply still goes through ``enforcement.reconcile_*``
gates — this file never calls nft itself.

Simulation uses :class:`TokenBucketLimiter` (pure Python, no kernel).
"""
from __future__ import annotations

import os
import time
from dataclasses import dataclass, field
from typing import Any


def quarantine_action() -> str:
    """Return ``rate_limit`` (default) or ``block`` (legacy hard drop)."""
    raw = (os.environ.get('TRUSTEDGE_PHYSICAL_QUARANTINE_ACTION') or 'rate_limit').strip().lower()
    if raw in ('block', 'drop', 'hard', 'hard_drop'):
        return 'block'
    return 'rate_limit'


def rate_pps() -> int:
    try:
        v = int((os.environ.get('TRUSTEDGE_PHYSICAL_QUARANTINE_RATE_PPS') or '20').strip())
    except ValueError:
        v = 20
    return max(1, min(v, 100_000))


def rate_burst() -> int:
    try:
        v = int((os.environ.get('TRUSTEDGE_PHYSICAL_QUARANTINE_BURST') or '40').strip())
    except ValueError:
        v = 40
    return max(1, min(v, 1_000_000))


def rate_config() -> dict[str, Any]:
    action = quarantine_action()
    pps = rate_pps()
    burst = rate_burst()
    return {
        'action': action,
        'rate_pps': pps,
        'burst': burst,
        'unit': 'packets_per_second',
        'accounting': 'per_ether_saddr',
        'interface': 'eth1',
        'description': (
            f'Per-MAC token bucket {pps}/s burst {burst} on eth1 '
            if action == 'rate_limit' else
            'Hard drop all matching eth1 source MAC packets'
        ),
    }


@dataclass
class TokenBucketLimiter:
    """In-process per-device packet token bucket (simulation / unit tests)."""

    rate_pps: float
    burst: float
    tokens: float = field(init=False)
    last_ts: float = field(init=False)
    packets_allowed: int = 0
    packets_dropped: int = 0
    active: bool = True

    def __post_init__(self) -> None:
        self.rate_pps = float(self.rate_pps)
        self.burst = float(self.burst)
        self.tokens = float(self.burst)
        self.last_ts = time.monotonic()

    def _refill(self, now: float | None = None) -> None:
        now = time.monotonic() if now is None else now
        elapsed = max(0.0, now - self.last_ts)
        self.last_ts = now
        self.tokens = min(self.burst, self.tokens + elapsed * self.rate_pps)

    def offer(self, n: int = 1, *, now: float | None = None) -> int:
        """Accept up to *n* packets; return how many were allowed."""
        if not self.active or n <= 0:
            if n > 0 and not self.active:
                self.packets_allowed += n
                return n
            return 0
        self._refill(now)
        allowed = 0
        for _ in range(n):
            if self.tokens >= 1.0:
                self.tokens -= 1.0
                allowed += 1
            else:
                break
        dropped = n - allowed
        self.packets_allowed += allowed
        self.packets_dropped += dropped
        return allowed

    def offer_batch(self, n: int, *, now: float | None = None) -> dict[str, int]:
        allowed = self.offer(n, now=now)
        return {
            'offered': n,
            'allowed': allowed,
            'dropped': n - allowed,
            'packets_allowed_total': self.packets_allowed,
            'packets_dropped_total': self.packets_dropped,
        }

    def deactivate(self) -> None:
        self.active = False

    def as_dict(self) -> dict[str, Any]:
        return {
            'rate_pps': self.rate_pps,
            'burst': self.burst,
            'tokens': round(self.tokens, 3),
            'active': self.active,
            'packets_allowed': self.packets_allowed,
            'packets_dropped': self.packets_dropped,
        }


class PerDeviceRateRegistry:
    """Independent token buckets keyed by MAC (never shared)."""

    def __init__(self, rate_pps: float | None = None, burst: float | None = None):
        self.rate_pps = float(rate_pps if rate_pps is not None else rate_pps_default())
        self.burst = float(burst if burst is not None else rate_burst())
        self._buckets: dict[str, TokenBucketLimiter] = {}

    def ensure(self, mac: str) -> TokenBucketLimiter:
        if mac not in self._buckets:
            self._buckets[mac] = TokenBucketLimiter(self.rate_pps, self.burst)
        return self._buckets[mac]

    def remove(self, mac: str) -> dict[str, Any] | None:
        b = self._buckets.pop(mac, None)
        if b is None:
            return None
        b.deactivate()
        return b.as_dict()

    def offer(self, mac: str, n: int = 1, *, now: float | None = None) -> dict[str, int]:
        return self.ensure(mac).offer_batch(n, now=now)

    def snapshot(self) -> dict[str, dict[str, Any]]:
        return {m: b.as_dict() for m, b in self._buckets.items()}


def rate_pps_default() -> int:
    return rate_pps()


def nft_rate_rule_argv(chain: str, *, pps: int | None = None, burst: int | None = None) -> list[str]:
    """Fixed argv for per-MAC meter drop-on-excess (no user-controlled tokens)."""
    pps = int(pps if pps is not None else rate_pps())
    burst = int(burst if burst is not None else rate_burst())
    if chain not in ('input_physical', 'forward_physical'):
        raise ValueError('chain must be input_physical|forward_physical')
    meter = 'te_q_in' if chain == 'input_physical' else 'te_q_fwd'
    # iifname eth1 ether saddr @quarantine_mac meter NAME {
    #   ether saddr limit rate over N/second burst M packets
    # } counter drop comment "..."
    return [
        'nft', 'add', 'rule', 'inet', 'trustedge', chain,
        'iifname', 'eth1',
        'ether', 'saddr', '@quarantine_mac',
        'meter', meter, '{',
        'ether', 'saddr', 'limit', 'rate', 'over', f'{pps}/second',
        'burst', str(burst), 'packets',
        '}',
        'counter', 'drop',
        'comment', f'"quarantine rate excess {chain}"',
    ]


def nft_block_rule_argv(chain: str) -> list[str]:
    if chain not in ('input_physical', 'forward_physical'):
        raise ValueError('chain must be input_physical|forward_physical')
    return [
        'nft', 'add', 'rule', 'inet', 'trustedge', chain,
        'iifname', 'eth1',
        'ether', 'saddr', '@quarantine_mac',
        'counter', 'drop',
        'comment', '"quarantine physical endpoint"',
    ]


def parse_chain_counters(nft_json: dict[str, Any]) -> dict[str, int]:
    """Best-effort packets dropped by quarantine rules (aggregate). Never invent."""
    dropped = 0
    found = False
    for item in nft_json.get('nftables') or []:
        if not isinstance(item, dict) or 'rule' not in item:
            continue
        rule = item['rule']
        if not isinstance(rule, dict):
            continue
        expr = rule.get('expr') or []
        comment = ''
        counter_packets = None
        for e in expr:
            if not isinstance(e, dict):
                continue
            if 'comment' in e:
                comment = str(e.get('comment') or '')
            if 'counter' in e and isinstance(e['counter'], dict):
                try:
                    counter_packets = int(e['counter'].get('packets') or 0)
                except (TypeError, ValueError):
                    counter_packets = None
        if 'quarantine' in comment.lower() and counter_packets is not None:
            found = True
            dropped += counter_packets
    if not found:
        return {}
    return {'packets_dropped_aggregate': dropped}
