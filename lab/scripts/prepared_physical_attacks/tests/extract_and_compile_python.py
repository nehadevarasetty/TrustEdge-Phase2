#!/usr/bin/env python3
"""Extract <<'PY' / <<PY heredoc bodies from the monitor script and compile them."""
from __future__ import annotations

import pathlib
import re
import sys


def main() -> int:
    path = pathlib.Path(sys.argv[1])
    text = path.read_text()
    # Lines like: python3 - <<'PY'  OR  python3 - "$a" "$b" <<'PY'  OR  python - <<'PY'
    pattern = re.compile(
        r"(?:python3|python)(?:[^\n]*?)\s+<<(['\"]?)PY\1\n(.*?)^PY\s*$",
        re.M | re.S,
    )
    matches = pattern.findall(text)
    if not matches:
        print("NO_PYTHON_BLOCKS_FOUND", file=sys.stderr)
        return 1
    for i, (_q, body) in enumerate(matches):
        try:
            compile(body, f"{path.name}:block{i}", "exec")
        except SyntaxError as exc:
            print(f"SYNTAX_ERROR block{i}: {exc}", file=sys.stderr)
            return 1
    print(f"compiled_ok {len(matches)} blocks")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
