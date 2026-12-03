# MailHog Validation
**Status:** Deployed · Verified

- Container `trustedge-lab-mailhog` healthy (ARM64)
- API `http://127.0.0.1:8025` on Pi · message total ~43 at capture (no wipe)
- SMTP internal-only (compose); UI localhost-bound pattern preserved
- Persistent maildir volume (prior session validated — not re-torn-down)
- Watermark/dedup: prior tests pass; no historical flood this session
- Contexts: Docker tier/attack vs physical_anomaly labels remain isolated in prior E2E evidence
