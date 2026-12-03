# Safety and Limitations

## Observed safety this session

- Never set `TRUSTEDGE_LIVE=1`
- No enforcement marker created
- No nftables quarantine mutations
- Evaluator not restarted to clear degraded
- No `docker compose down -v` / no DB wipe / no git commit/push
- Firewall recreate only (preserves evaluator PID 1302)

## Limitations (honest)

1. Sticky evaluator `degraded` + cumulative IPC counters remain.
2. Mild/strong physical attacks **not executed** (Windows operator required).
3. Mac has no `pwsh` — parser validation pending on Windows.
4. Rare physical anomalies HTTP latency at SQLite writer boundaries.
5. Logical QUARANTINE ≠ physical block while LIVE=0.
