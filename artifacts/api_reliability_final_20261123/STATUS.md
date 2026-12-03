# API Reliability Work Status — 2026-11-23

## Root cause
PostgreSQL QueuePool exhaustion (idle-in-transaction session leak) → capture soft-error → `/p1/status.ready=false` → UI **API DEGRADED** despite HTTP 200.

## Code + tests
- Fixes in `pg_storage`, `engine`, `phase1_compat`, `phase1_auth`, `collection`, `phase1.html`, physical compose.
- Local tests: `28 passed` (`test_api_health_separation` + related subset).

## Live state (pre-recreate)
- Firewall container healthy; endpoints often 200 but slow; capture.running=false; sticky QueuePool error string.
- Host files updated; **running container still serves stale RO bind inodes** for phase1.html.
- Idle-in-transaction backends terminated (temporary); leak returns until recreate loads new `release_thread`.

## Blocked on your approval
See `FIREWALL_RECREATE_APPROVAL.md` — recreate `trustedge-lab-firewall` only.

## After approval (agent will)
1. Recreate firewall `--no-deps --force-recreate`.
2. Verify `/p1/status` shows `api_available` + capture running.
3. Endpoint latency matrix + browser both modes.
4. Complete package metrics / evidence.
