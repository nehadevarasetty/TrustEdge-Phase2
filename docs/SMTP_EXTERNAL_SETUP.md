# TrustEdge external SMTP setup (secrets excluded)

Lab default remains **MailHog** (`TRUSTEDGE_EMAIL_BACKEND=mailhog`). External delivery is opt-in.

## Required values (you must supply)

| Variable | Example shape | Notes |
|----------|---------------|-------|
| `TRUSTEDGE_EMAIL_BACKEND` | `smtp` | Required for external delivery |
| `TRUSTEDGE_SMTP_HOST` | `smtp.example.com` | Provider hostname — **not** hard-coded |
| `TRUSTEDGE_SMTP_PORT` | `587` or `465` | 587→STARTTLS default; 465→SSL default |
| `TRUSTEDGE_SMTP_USERNAME` | account identifier | |
| `TRUSTEDGE_SMTP_PASSWORD` | app password / secret | **Never commit** |
| `TRUSTEDGE_SMTP_USE_TLS` | `1` / `0` | STARTTLS (typical on 587) |
| `TRUSTEDGE_SMTP_USE_SSL` | `1` / `0` | Implicit TLS (typical on 465) |
| `TRUSTEDGE_EMAIL_FROM` | `trustedge@yourdomain` | Must be allowed by provider |
| `TRUSTEDGE_EMAIL_TO` | **your real inbox** | Do **not** leave `operator@lab.local` or `@example.com` |

Optional: `TRUSTEDGE_ANOMALY_EMAIL_COOLDOWN_SEC` (default `900`) — suppresses repeated physical **ML anomaly** emails per MAC; hard-rule and tier-transition mails are not cooldown-gated the same way.

## Secure storage on the Pi (recommended)

Create a root-only env file **outside Git**:

```bash
ssh rpi 'sudo install -d -m 700 /etc/trustedge/secrets'
ssh rpi 'sudo tee /etc/trustedge/secrets/smtp.env >/dev/null' <<'EOF'
TRUSTEDGE_EMAIL_BACKEND=smtp
TRUSTEDGE_SMTP_HOST=REPLACE_SMTP_HOST
TRUSTEDGE_SMTP_PORT=587
TRUSTEDGE_SMTP_USERNAME=REPLACE_USERNAME
TRUSTEDGE_SMTP_PASSWORD=REPLACE_PASSWORD
TRUSTEDGE_SMTP_USE_TLS=1
TRUSTEDGE_SMTP_USE_SSL=0
TRUSTEDGE_EMAIL_FROM=REPLACE_FROM@yourdomain
TRUSTEDGE_EMAIL_TO=REPLACE_REAL_INBOX@yourdomain
TRUSTEDGE_MAIL_ENABLED=1
EOF
ssh rpi 'sudo chmod 600 /etc/trustedge/secrets/smtp.env'
```

Wire into Compose (host project dir `/opt/trustedge-p1-stage/lab`) by adding to the firewall service (or a root-owned `.env` that Compose loads):

```bash
# On Pi — edit compose override or export before `docker compose up`
# Prefer: env_file: [/etc/trustedge/secrets/smtp.env] on firewall service
```

Then recreate **only** the firewall container (do not `-v`, do not restart evaluator/postgres/mailhog unless required):

```bash
ssh rpi 'cd /opt/trustedge-p1-stage/lab && docker compose -f docker-compose.yml -f docker-compose.physical-phase1.yml -f docker-compose.mailhog.yml up -d --no-deps --force-recreate firewall'
```

## Safety gates in code

- Backend `smtp` **refuses** to send while `TRUSTEDGE_EMAIL_TO` is still a placeholder (`@example.com`, `operator@lab.local`, `operator@localhost`).
- Delivery is asynchronous (background worker); failures are logged without passwords.
- Messages include header `X-TrustEdge-Email-Backend: mailhog|smtp` so MailHog capture is distinguishable from external SMTP.

## Verification

1. Keep MailHog running for lab capture when backend=`mailhog`.
2. After configuring real SMTP, trigger a **lab-safe** notification (e.g. Docker attack-sim start in simulation mode) **only when you intend to email the real inbox**.
3. Confirm the message in the real mailbox **and** check firewall logs for `email_delivered backend=smtp` (no password fields).
4. Until you supply host/user/password/recipient, **external delivery is NOT claimed**.

## Still required from you

1. Real SMTP host, port, TLS mode  
2. SMTP username + password (or app password)  
3. Real `TRUSTEDGE_EMAIL_TO` inbox  
4. Explicit approval to send the first external test message  
