# Final integration — validation report

**UTC:** 2026-11-23  
**Branch:** `phase-a-software-release` @ `05b6b41` (no commits made)

## A. Email

| Item | Result |
|------|--------|
| MailHog backend | Still default; working (`mail_total` 97 after deploy) |
| Code changes | `notifications.py`: backends `mailhog`/`smtp`, async worker, STARTTLS/SSL, placeholder TO guard, ML anomaly 900s cooldown, `X-TrustEdge-Email-Backend` |
| Tests | `pytest tests/test_notifications_mail.py` → **12 passed** |
| External delivery | **NOT performed** — need real host/user/password/`TRUSTEDGE_EMAIL_TO` |
| Setup doc | `docs/SMTP_EXTERNAL_SETUP.md` |
| Pi deploy | notifications + mailhog compose remounted; evaluator PID **1302** preserved |

## B. PowerShell

| Item | Result |
|------|--------|
| Script hashes | **MATCH** prior recorded SHA-256 (mild/strong/monitor/README) |
| Bounds | Mild 45s/120/100–5000ms → `:8080`; Strong 30s/101–200/20–1000ms → `:9` closed |
| Parser on agent Mac | **NOT RUN** — no `pwsh`/`powershell` |
| Windows identity | Pi neigh: MAC `84:2a:fd:92:ae:91` → IP **192.168.10.79** REACHABLE |
| Helper script | `lab/scripts/prepared_physical_attacks/windows_preflight_validate.ps1` (for laptop) |

## C. Mild physical test

**NOT RUN** — Windows PowerShell session unavailable from this Mac agent.  
Exact next step: run `windows_preflight_validate.ps1` on laptop, Pi monitor, then `mild_if_http_burst.ps1`.

## D. Strong SYN test

**BLOCKED** — awaiting your explicit approval.

Verified parameters:

- Target `192.168.10.1:9` (closed), MaxSeconds=30, MaxAttempts=120, DelayMs=50  
- May cause sticky QUARANTINE via `SYN_FLOOD`  
- Reply with explicit approval text to proceed after dual preflight PASS

## E. Quarantine / recovery

- Logical Q ≠ LIVE block (LIVE marker absent)  
- Lift: `POST /p1/devices/<ip>/lift-quarantine` → physical inbox (`physical_operator.py`)  
- **Lift not executed**

## F. PDF

| Path | Notes |
|------|-------|
| `docs/TrustEdge_Complete_Technical_Documentation.md` | Full chapters 1–20 + appendices |
| `docs/TrustEdge_Complete_Technical_Documentation.pdf` | WeasyPrint render; **~18–20 pages** dense verified content (not padded) |

## G. System health (post-deploy)

| Subsystem | Status |
|-----------|--------|
| API / Docker capture | available / ok |
| Evaluator | PID **1302**, state JSON **`degraded`**, ipc_failures=52 — **not restarted** |
| Postgres | healthy |
| MailHog | healthy |
| LIVE enforcement | absent |
| Windows device | CAUTIOUS trust≈0.70 |

## H. Outstanding — actions for you

1. Supply SMTP host/port/TLS/username/password + real `TRUSTEDGE_EMAIL_TO`; approve first external send.  
2. On Windows laptop: run `windows_preflight_validate.ps1`; paste output.  
3. Approve mild test execution after preflight.  
4. Separately approve strong SYN if desired.  
5. Optionally investigate evaluator `degraded` / IPC (do not force “healthy”).  
