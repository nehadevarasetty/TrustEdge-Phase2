"""Cumulative normal/bad observation-window counts (distinct from streaks).

Streaks (normal_streak / anomaly_streak) reset when the opposite class arrives —
they drive CAUTIOUS↔TRUSTED gates. Cumulative counters must never reset each other.
"""
from __future__ import annotations

from typing import Any

# Match frozen Phase 1 score bands (detection.NOISE_FLOOR / ANOMALY_THRESHOLD).
NOISE_FLOOR = 0.50
ANOMALY_THRESHOLD = 0.70

HARD_REASONS = frozenset({
    'SYN_FLOOD',
    'VOLUME_ANOMALY',
    'PORT_SCAN',
    'VPN_TUNNEL_DETECTED',
})

# Reasons that are not classifiable observations (incomplete / paused / learning).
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
    """Return ``'normal'``, ``'bad'``, or ``None`` (do not count).

    Mid-band scores (0.50 ≤ score < 0.70) without a hard rule are neither —
    they freeze streaks but are not cumulative normal or bad.
    """
    if state is not None and str(state).upper() not in ('COMPLETE', ''):
        # Physical INCOMPLETE rows never count.
        if str(state).upper() == 'INCOMPLETE':
            return None
    reason_s = str(reason or '').strip()
    if reason_s in EXCLUDED_REASONS:
        return None
    # Physical baseline admission before scoring uses reason 'complete' with no score.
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


def classify_docker_window(row: dict) -> str | None:
    return classify_observation(
        reason=row.get('reason'),
        score=row.get('score'),
        hard=row.get('hard'),
        state=None,
    )


def classify_physical_window(row: dict) -> str | None:
    return classify_observation(
        reason=row.get('reason'),
        score=row.get('score'),
        hard=False,
        state=row.get('state'),
    )


def count_from_rows(rows: list[dict], *, physical: bool = False) -> dict[str, int]:
    normal = bad = 0
    fn = classify_physical_window if physical else classify_docker_window
    for row in rows:
        kind = fn(row)
        if kind == 'normal':
            normal += 1
        elif kind == 'bad':
            bad += 1
    return {
        'normal_windows': normal,
        'bad_windows': bad,
        'classified_windows': normal + bad,
    }
