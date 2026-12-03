"""Cumulative normal/bad observation-window counts for physical evaluator.

Mirrors trustedge.window_counts — keep rules identical. Streaks remain separate.
"""
from __future__ import annotations

from typing import Any

NOISE_FLOOR = 0.50
ANOMALY_THRESHOLD = 0.70

HARD_REASONS = frozenset({
    'SYN_FLOOD',
    'VOLUME_ANOMALY',
    'PORT_SCAN',
    'VPN_TUNNEL_DETECTED',
})

EXCLUDED_REASONS = frozenset({
    'insufficient_packets',
    'quarantined',
    'learning',
    'infrastructure_exempt',
    'relearn_baseline',
    'manual_lift',
    'invalid_packet',
    'watermark_incomplete',
    'sequence_gap',
    'epoch_change',
    'exporter_restart',
    'phase1_queue_overflow',
    'phase1_queue_full',
    'socket_send_failed',
    'ipc_disconnect',
    'loss_channel_overflow',
    'release_pin_mismatch',
})


def classify_observation(
    *,
    reason: str | None = None,
    score: Any = None,
    hard: Any = False,
    state: str | None = None,
) -> str | None:
    if state is not None and str(state).upper() == 'INCOMPLETE':
        return None
    reason_s = str(reason or '').strip()
    if reason_s in EXCLUDED_REASONS:
        return None
    if reason_s == 'complete' and score is None:
        return None
    hard_b = bool(hard) if not isinstance(hard, str) else hard.lower() in (
        '1', 'true', 'yes')
    if hard_b or reason_s in HARD_REASONS:
        return 'bad'
    if score is None or score == '':
        return None
    try:
        value = float(score)
    except (TypeError, ValueError):
        return None
    if value >= ANOMALY_THRESHOLD:
        return 'bad'
    if value < NOISE_FLOOR:
        return 'normal'
    return None


def count_physical_windows(rows: list[dict]) -> dict[str, int]:
    normal = bad = 0
    for row in rows:
        kind = classify_observation(
            reason=row.get('reason'),
            score=row.get('score'),
            hard=False,
            state=row.get('state'),
        )
        if kind == 'normal':
            normal += 1
        elif kind == 'bad':
            bad += 1
    return {
        'normal_windows': normal,
        'bad_windows': bad,
        'classified_windows': normal + bad,
    }
