# MailHog persistence procedure (short)

1. **Backend:** MailHog v1.0.1 `MH_STORAGE=maildir`, `MH_MAILDIR_PATH=/maildir`, named volume `mailhog-maildir`.
2. **Never destroy** the volume (`compose down -v` / `volume rm` forbidden for lab data).
3. **Startup always** uses three files: `docker-compose.yml` + `physical-phase1.yml` + `mailhog.yml` (systemd example updated).
4. **Watermark** lives on host `/var/lib/trustedge/notify/` (bind-mounted); primes on first sight — no historical flood.
5. **Activation** after approval: recreate MailHog + firewall only; see `APPROVAL_PACKAGE.md`.
