"""Phase 1 export enable/disable — defaults DISABLED until authorized deployment."""
from __future__ import annotations

import os


_TRUTHY = frozenset({'1', 'true', 'yes', 'on'})
_FALSY = frozenset({'', '0', 'false', 'no', 'off'})


def phase1_export_enabled(environ: dict[str, str] | None = None) -> bool:
    """Return True only when explicitly enabled (fail-closed).

    Truthy: ``1``, ``true``, ``yes``, ``on`` (case-insensitive).
    Falsy / default: unset, ``0``, ``false``, ``no``, ``off``.
    Any other value is treated as disabled (never accidentally enables export).
    """
    env = os.environ if environ is None else environ
    raw = (env.get('TRUSTEDGE_PHASE1_EXPORT') or '').strip().lower()
    if raw in _TRUTHY:
        return True
    if raw in _FALSY:
        return False
    return False  # invalid → fail-closed disabled


def phase1_queue_maxsize(environ: dict[str, str] | None = None) -> int:
    env = os.environ if environ is None else environ
    try:
        return max(16, int(env.get('TRUSTEDGE_PHASE1_QUEUE_MAXSIZE', '1024')))
    except ValueError:
        return 1024


def phase1_loss_queue_maxsize(environ: dict[str, str] | None = None) -> int:
    env = os.environ if environ is None else environ
    try:
        return max(32, int(env.get('TRUSTEDGE_PHASE1_LOSS_QUEUE_MAXSIZE', '4096')))
    except ValueError:
        return 4096
