# Viva Questions and Answers

**Q: Why was the dashboard showing API DEGRADED when the API process was up?**  
A: `/status` folded Docker capture/QueuePool health into a single ready bit. Capture starvation made `ready=false` even though HTTP served. We split `api_available` vs `capture_ok` and updated the UI label.

**Q: What caused QueuePool exhaustion?**  
A: Thread-local SQLAlchemy sessions remained idle-in-transaction after SELECTs. Concurrent polls held all pool slots. Fix: ephemeral read sessions + rollback on release + larger pool headroom.

**Q: Is evaluator_status=degraded a failure?**  
A: Not necessarily. Ours is sticky historical IPC (`ipc_failures=52`) with `fatal_reason=null`, healthy loss channel, and fresh COMPLETE windows — observation continues.

**Q: Docker vs Physical data mixing?**  
A: Separate stores (PostgreSQL vs SQLite), `observation_context` on API rows, dashboard mode filter. Anomalies requests should pass `docker_simulation` or `physical_observation`.

**Q: Can TrustEdge block the laptop today?**  
A: Not with LIVE=0 / no enforcement marker. Logical QUARANTINE is scoring state only unless LIVE enforcement is enabled (forbidden in this lab).

**Q: What does SYN_FLOOD require?**  
A: Frozen hard rule: syn_count>100 and other-TCP-like remainder <10 in a 60s window — not guaranteed by MaxAttempts alone if background TCP dilutes the window.
