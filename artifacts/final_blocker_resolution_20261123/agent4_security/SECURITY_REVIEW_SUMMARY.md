# Agent 4 — Security review summary (carried into lead merge)

Agent 4 (id `52a325e4-4087-4850-bad0-6c53348b95cd`) wrote directly into the main workspace (no separate worktree directory). Deliverables retained:

- `tests/helpers/__init__.py`
- `tests/helpers/ast_imports.py`
- `tests/test_physical_evaluator.py` (AST-based nftables safety)

## Findings (read-only review at agent time)

| Area | Severity | Lead disposition after merge |
|------|----------|------------------------------|
| Anomaly Events gen/`_anomalyLoading` race | High (UI) | **Fixed in source** via Agent1 `phase1.html` + lifecycle tests |
| MailHog no volume / overlay omitted from unit | Medium | **Fixed in source**; live recreate still needs approval |
| Notify watermark path / mounts inert on live | Medium | **Fixed in source** (`/var/lib/trustedge/notify/…`); live mount still pending |
| Enforcement | Low / plan-only | Unchanged; still plan-only |

## NFT test fix

Replaced naive `assertNotIn('nftables', src.lower())` false-positive on comment “never mutates nftables here” with AST import/call-site checks in `tests/helpers/ast_imports.py`.
