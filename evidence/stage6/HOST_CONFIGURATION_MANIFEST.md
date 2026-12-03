# Stage 6 — Host configuration manifest

## Export gate (fail-closed)

| Variable | Initial value | Effect |
|----------|---------------|--------|
| `TRUSTEDGE_PHASE1_EXPORT` | `0` / unset | Phase 2 single-queue path; no exporter threads |
| truthy (`1/true/yes/on`) | **Forbidden** until Phase D auth | Enables Phase2-primary bridge + IPC exporters |

## Paths

| Variable | Default / example |
|----------|-------------------|
| `TRUSTEDGE_PHASE1_INTEGRATION_ROOT` | `/opt/trustedge-phase1-integration` |
| `TRUSTEDGE_PHASE1_RELEASE_ROOT` | `…/artifacts/phase1-release-pin` |
| `TRUSTEDGE_PHYSICAL_DB` | `/var/lib/trustedge/physical-phase1.sqlite` |
| `TRUSTEDGE_PHYSICAL_STATE` | `/var/lib/trustedge/physical-phase1-state.json` |
| `TRUSTEDGE_PHASE1_PACKET_SOCK` | `/run/trustedge/phase1-packets.sock` |
| `TRUSTEDGE_PHASE1_CONTROL_SOCK` | `/run/trustedge/phase1-control.sock` |
| `PYTHONPATH` (evaluator unit) | `/opt/trustedge-phase1-integration` |
| `WorkingDirectory` | `/opt/trustedge-phase1-integration` |

## Services

| Unit | Role | Notes |
|------|------|-------|
| `trustedge-runtime.service` | Phase 2 host AF_PACKET + engine | Existing; export OFF initially |
| `trustedge-phase1-evaluator.service` | Observation evaluator | See corrected `.service.example` |

## Enforcement

- No env var enables physical enforcement.
- Evaluator state / dashboard: `enforcement_available=false`.
- Phase 2 `NftablesAdapter` remains Phase 2 only — out of scope for physical Phase 1 enablement.
