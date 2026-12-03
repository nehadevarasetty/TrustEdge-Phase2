# Safety Boundaries & Limitations

## Hard boundaries observed this session

| Rule | Status |
|------|--------|
| No `TRUSTEDGE_LIVE=1` | Confirmed absent on firewall |
| No physical enforcement marker | `/var/lib/trustedge/physical-enforcement.live` absent |
| No nftables quarantine mutations | Set absent / empty |
| No physical operator lift | Not performed |
| No `docker compose down -v` | Not used |
| No PostgreSQL/SQLite wipe | Not performed |
| No evaluator restart | PID 1302 unchanged |
| No git commit/push | Not performed |
| No frozen algorithm edits | Not performed |

## Lab actions that did occur (documented)

- MailHog `--force-recreate --no-deps` (persistence test).
- Brief Docker **simulation** attack on `172.20.0.12` to prove docker notification labels; then stopped and lift-quarantine in **Docker mode only**.
- ICMP ping to `192.168.10.79` to refresh neigh REACHABLE.

## Limitations to state in a viva

1. Sticky evaluator `degraded` + cumulative IPC/queue counters without restart.
2. Physical Timeline may look sparse if sidecar not refreshed; SQLite trust_history is authoritative for growth.
3. Mild/strong Windows experiments pending operator execution / approval.
4. PowerShell parser not executed on Windows from this agent host.
5. Natural laptop traffic already produces intermittent high anomaly scores — do not over-claim script causation without timestamp correlation.
6. Logical QUARANTINE ≠ physical isolation when LIVE is off.
