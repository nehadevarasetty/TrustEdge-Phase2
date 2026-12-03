# MailHog & Notification Validation
**Date:** 2026-11-23

## Runtime

| Item | Evidence |
|------|----------|
| Container | `trustedge-lab-mailhog` healthy |
| Storage | `MH_STORAGE=maildir`, volume `lab_mailhog-maildir` |
| SMTP from firewall | `TRUSTEDGE_SMTP_HOST=mailhog`, port `1025`, `TRUSTEDGE_MAIL_ENABLED=1` |
| Watermark | `/var/lib/trustedge/notify/physical-notify-watermark.json` schema `physical-notify-watermark-v1` (max_window_id advancing) |
| UI bind | `127.0.0.1:8025` on Pi only (not exposed on eth0) |

## Persistence proof

```
before_recreate=13
docker compose … up -d --no-deps --force-recreate mailhog
after_recreate=13
MAILHOG_PERSISTENCE=PASS
```

## Observation-context labels

| Context | Example subjects observed |
|---------|---------------------------|
| `physical_observation` | `[TrustEdge] physical_anomaly (physical_observation) 192.168.10.79` (and `.120`) |
| `docker_simulation` | `[TrustEdge] attack_simulation_started (docker_simulation) 172.20.0.12` |
| `docker_simulation` | `[TrustEdge] tier_changed (docker_simulation) 172.20.0.12` |

From/To: `trustedge@lab.local` → `operator@lab.local`.

## Dedup / watermark

Watermark file updates with `max_window_id` as physical windows notify. Recreating MailHog does **not** wipe maildir. Restarting notify path should not re-blast historical windows already past the watermark (design intent; watermark present and advancing).

## SMTP failure isolation

Unit tests in `tests/test_notifications_mail.py` cover mail-disabled / SMTP unavailable without raising into the scoring path (9 tests in blocker suite — all green in full run).

## External mail

No external SMTP hosts used. Lab-only MailHog.
