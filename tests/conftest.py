"""Ensure repo-root packages (host_capture, physical_phase1) are importable.

trustedge is installed editable into .venv; host_capture and physical_phase1
live at the repository root and are not declared as package modules of
trustedge. Adding the repo root to sys.path makes `pytest tests/` work
without requiring a manual PYTHONPATH export.
"""
from __future__ import annotations

import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
_root_s = str(_ROOT)
if _root_s not in sys.path:
    sys.path.insert(0, _root_s)
