# Stage 6 — Deployment manifest (local package)

**Not authorized for Pi install.** Copy set for a future separately authorized session.

## Integration tree → Pi target

| Source (local) | Suggested Pi path |
|----------------|-------------------|
| `host_capture/` | `/opt/trustedge-phase1-integration/host_capture/` |
| `physical_phase1/` | `/opt/trustedge-phase1-integration/physical_phase1/` |
| `artifacts/phase1-release-pin/` | `/opt/trustedge-phase1-integration/artifacts/phase1-release-pin/` |
| `deployment/raspberry-pi/trustedge-phase1-evaluator.service.example` | `/etc/systemd/system/trustedge-phase1-evaluator.service` (after review) |
| `deployment/raspberry-pi/phase1-export.env.example` | `/etc/trustedge/phase1-export.env` |
| `docs/TRUSTEDGE_STAGE_6_COMMISSIONING_READINESS.md` | keep with package |
| `docs/PHYSICAL_PHASE1_ROLLBACK.md` | keep with package |

## Host-runtime tree → Pi target

| Source (local) | Suggested Pi path |
|----------------|-------------------|
| `trustedge-phase2-nihaarika/src/runtime/phase1_export.py` | alongside existing `src/runtime/` on Pi host runtime |
| `trustedge-phase2-nihaarika/src/runtime/pi_service.py` | replace only after backup + authorization |

## Initial commissioning flags

- `TRUSTEDGE_PHASE1_EXPORT=0` (mandatory for Phase A–C)
- No nftables / CAP_NET_ADMIN on evaluator unit
- Do not modify eth0/eth1, DHCP, DNS, or routing

## Checksums

See `SOURCE_VERSION_AND_SHA256.txt`, `DEPLOY_EXAMPLES.sha256`, `HOST_WIRE_HASHES.txt`, and pin hashes in `PIN_VERIFY.json`.
