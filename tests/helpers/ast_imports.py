"""AST helpers for import / call-site safety checks (no substring false positives)."""
from __future__ import annotations

import ast
from pathlib import Path
from typing import Iterable


# Packages / modules that must never be imported by the physical evaluator.
PROHIBITED_IMPORT_ROOTS = frozenset({
    'nftables',
    'nft',
    'pyroute2',  # netlink/nft helper stacks sometimes used for live mutation
})

# Attribute / name callees that imply live nft mutation from evaluator code.
PROHIBITED_CALL_NAMES = frozenset({
    'nft',
    'nftables',
    'apply_plan',
    'apply_enforcement',
    'execute_plan',
    'mutate_nft',
    'run_nft',
})


def _module_parts(name: str | None) -> list[str]:
    if not name:
        return []
    return [p for p in name.replace('\\', '/').split('.') if p]


def imported_module_names(tree: ast.AST) -> set[str]:
    """Return fully-qualified module roots referenced by Import / ImportFrom."""
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                parts = _module_parts(alias.name)
                if parts:
                    found.add(parts[0])
                    found.add('.'.join(parts))
        elif isinstance(node, ast.ImportFrom):
            # Relative imports (level>0) within physical_phase1 are fine; still
            # record the relative module name for enforcement.* checks.
            mod = node.module or ''
            parts = _module_parts(mod)
            if parts:
                found.add(parts[0])
                found.add('.'.join(parts))
            for alias in node.names:
                if alias.name == '*':
                    continue
                # from X import nftables  / from X import nft
                found.add(alias.name)
                if parts:
                    found.add('.'.join(parts + [alias.name]))
    return found


def prohibited_imports_present(
    tree: ast.AST,
    *,
    prohibited: Iterable[str] = PROHIBITED_IMPORT_ROOTS,
) -> list[str]:
    """Return list of prohibited import names found in *tree*."""
    banned = {p.lower() for p in prohibited}
    hits: list[str] = []
    for name in sorted(imported_module_names(tree)):
        root = name.split('.', 1)[0].lower()
        if root in banned or name.lower() in banned:
            hits.append(name)
    return hits


def _call_name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


def prohibited_calls_present(
    tree: ast.AST,
    *,
    prohibited: Iterable[str] = PROHIBITED_CALL_NAMES,
) -> list[str]:
    """Return call names that look like live nft / enforcement mutation."""
    banned = {p.lower() for p in prohibited}
    hits: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = _call_name(node.func)
        if name and name.lower() in banned:
            hits.append(name)
        # subprocess.run(['nft', ...]) / Popen(['nft', ...])
        if name in ('run', 'Popen', 'call', 'check_call', 'check_output'):
            if node.args:
                arg0 = node.args[0]
                if isinstance(arg0, (ast.List, ast.Tuple)) and arg0.elts:
                    first = arg0.elts[0]
                    if isinstance(first, ast.Constant) and isinstance(first.value, str):
                        if first.value.lower() in ('nft', 'nftables'):
                            hits.append(f'subprocess:{first.value}')
    return hits


def assert_module_has_no_nft_enforcement(
    path: str | Path,
    *,
    allow_enforcement_planner_import: bool = True,
) -> None:
    """Parse *path* and raise AssertionError if prohibited nft usage is found.

    When ``allow_enforcement_planner_import`` is True, importing
    ``physical_phase1.enforcement`` (or relative ``.enforcement``) for
    ``build_plan`` / ``persist_plan`` / ``reconcile_quarantine_set`` is
    permitted — reconcile is the sole gated apply entrypoint (nft argv stays
    inside enforcement.py). Direct ``nft`` / ``nftables`` imports and
    subprocess ``nft`` call sites inside the evaluator remain forbidden.
    """
    source = Path(path).read_text(encoding='utf-8')
    tree = ast.parse(source, filename=str(path))
    import_hits = prohibited_imports_present(tree)
    if import_hits:
        raise AssertionError(
            f'{path}: prohibited nft-related imports: {import_hits}')
    call_hits = prohibited_calls_present(tree)
    if call_hits:
        raise AssertionError(
            f'{path}: prohibited nft/enforcement call sites: {call_hits}')
    if not allow_enforcement_planner_import:
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                mod = (node.module or '').lower()
                if mod == 'enforcement' or mod.endswith('.enforcement'):
                    raise AssertionError(
                        f'{path}: enforcement module import not allowed')
