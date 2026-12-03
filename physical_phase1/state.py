"""Atomic physical-phase1-state.json publication."""
from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any


STATE_SCHEMA = 'physical-phase1-state-v1'


def publish_state(path: str | Path, payload: dict[str, Any]) -> None:
    """Write → flush → fsync → os.replace. Directory fsync where supported."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    body = dict(payload)
    body['schema'] = STATE_SCHEMA
    data = json.dumps(body, indent=2, sort_keys=True).encode('utf-8')
    fd, tmp_name = tempfile.mkstemp(
        prefix='.physical-phase1-state.', suffix='.tmp', dir=str(target.parent))
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_name, target)
        try:
            dir_fd = os.open(str(target.parent), os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def load_state(path: str | Path) -> dict[str, Any] | None:
    p = Path(path)
    if not p.is_file():
        return None
    try:
        return json.loads(p.read_text(encoding='utf-8'))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
