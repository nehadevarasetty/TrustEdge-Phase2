# End-to-End Pipeline Validation

## Docker Simulation path — VERIFIED

`Device traffic generator → Docker LAN → firewall capture → windows → PostgreSQL → /p1 API → dashboard → SMTP → MailHog`

Evidence:
- Five devices `172.20.0.10–.14` present with tiers/trust and `observation_context=docker_simulation`.
- Attack simulation start on thermostat produced MailHog subjects with `(docker_simulation)`.
- Learning/attacks ready flag true for lab.

## Physical path — VERIFIED (observation)

`Windows laptop/router → eth1 → exporter → IPC → physical evaluator → SQLite → state/events → API → dashboard → MailHog`

Evidence:
- Laptop MAC/IP REACHABLE; COMPLETE windows + trust_history rows.
- Gateway infrastructure-exempt.
- MailHog `physical_anomaly (physical_observation)` for `.79` / `.120`.
- Watermark advancing under `/var/lib/trustedge/notify/`.

## Isolation — VERIFIED

- Docker inventory uses `172.20.0.0/24` + PostgreSQL; physical uses MACs on `192.168.10.0/24` + SQLite.
- Notification subjects carry distinct observation-context tokens.
- Dashboard mode switch must not mix anomaly event contexts (lifecycle fix deployed).

## Not claimed

- Mild/strong scripted physical traffic E2E until Windows execution completes.
