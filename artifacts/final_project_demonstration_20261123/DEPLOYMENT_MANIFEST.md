# Deployment Manifest (as running on Pi)
**Reference release:** `artifacts/final_release_20261123/` + live verification 2026-11-23

## Deployed dashboard / notify SHAs (host bind mounts)

| Artifact | SHA-256 |
|----------|---------|
| `phase1.html` | `c56aadc10b9d94859ec0a8688b71b361e318036193e8b27ebea7d3bed5386168` |
| `trust_timeline.js` | `7ee4225e4243740a52dd8d576ccd048f97b8f30bd69ab4cc06417eb7d83c96d3` |
| `physical_notify_watch.py` | `30946d22b80ecea618164e8c3dfd32fc5ef64eed0c793be4a5f32cae6cfe4ea4` |
| `docker-compose.mailhog.yml` | `dcf50b4bd91d4ed0b34104826a1fe14b2ed4c4db7ec41666058ac837f98c0150` |

## Systemd

`trustedge-lab.service` ExecStart/Stop include:
`-f docker-compose.yml -f docker-compose.physical-phase1.yml -f docker-compose.mailhog.yml`

## Paths

| Path | Purpose |
|------|---------|
| `/opt/trustedge-phase1-dashboard/trustedge/static/` | Dashboard static binds |
| `/opt/trustedge-p1-stage/lab/` | Compose project |
| `/var/lib/trustedge/physical-phase1.sqlite` | Physical DB |
| `/var/lib/trustedge/physical-phase1-state.json` | Evaluator state |
| `/var/lib/trustedge/notify/` | Notify watermark bind |

## Prepared attack scripts (canonical repo)

See `logs/script_sha256.txt` and `scripts/` under this package.
