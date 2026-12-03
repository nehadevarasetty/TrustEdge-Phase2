# TrustEdge — Security and Data Leakage Audit

**Audit date:** 2026-12-02 10:58 UTC  
**Method:** Defensive static review + existing automated hardening/redaction tests  
**No offensive testing against external systems**  
**No secret values printed below**  
**No security-sensitive config silently changed**

---

## Executive summary

TrustEdge shows deliberate local-first design (loopback binds by default, Scapy `store=False` metadata reduction, JWT role gates, audit redaction helpers). Findings below are **documented**, not auto-remediated.

**Highest actionable finding this pass:** untracked `lab/.env.bak` contains credential-shaped values and is **not** covered by `.gitignore` (`*.env` does not match `.env.bak`). Risk is accidental `git add`. **Proposed fix (needs approval):** add `*.env.bak` / `lab/.env*` patterns and delete/rotate local backup secrets.

---

## A. Secrets and credential audit

| Finding ID | Component | Severity | Description | Evidence (paths only) | Fix implemented? |
|------------|-----------|----------|-------------|------------------------|------------------|
| SEC-01 | Lab env backup | **High** | `lab/.env.bak` untracked & not ignored; credential-shaped keys present | `lab/.env.bak` (`git status` shows `??`); `.gitignore` has `.env`/`*.env`/`lab/.env` but not `.bak` | **No** (proposed) |
| SEC-02 | Lab env file | Medium | `lab/.env` exists locally (gitignored) — ensure never force-added | `lab/.env` + `.gitignore` | N/A operational |
| SEC-03 | `.env.example` | Info | Placeholder credentials only | `.env.example` | OK |
| SEC-04 | Docs/lab README | Low | Documented example `lab-admin-password` string for lab bootstrap | `lab/README.md` | Acceptable if lab-only; rotate if reused elsewhere |
| SEC-05 | Tests | Info | Hardcoded test passwords/tokens in unit tests | `tests/test_phase1_compat.py`, `test_dashboard.py`, `test_postgresql_admin.py`, `test_audit_redaction.py` | OK for isolated tests |
| SEC-06 | JWT/API tokens in git history | UNVERIFIED | Full history secret scan not executed this pass | — | Proposed: `gitleaks`/trufflehog offline |
| SEC-07 | Frontend bundles | Info | Static JS; tokens expected in browser memory after login — not baked at build | `trustedge/static/*` | OK if session hygiene followed |

**Never commit** real `TRUSTEDGE_API_TOKEN`, `TRUSTEDGE_JWT_SECRET`, or admin passwords.

---

## B. Data exposure audit

| Channel | What may appear | Risk notes |
|---------|-----------------|------------|
| API `/p1/devices` | Device IP/MAC, trust, tiers, scores | Intended for authenticated operators; viewers read-only |
| Login response | JWT under `data.token` | Sensitive; HTTPS on hostile nets; lab often HTTP LAN |
| Logs/journals | Operational events; redaction helpers exist for audit strings | Ensure tokens not logged raw |
| SQLite/Postgres | MAC/IP, features, scores, model blobs | Protect file perms / Docker port exposure |
| Packet store | **Metadata only** intended (`store=False`) | VERIFIED design in `collection.py` / PHASE1_ML |
| Debug endpoints | `/p1/diagnostics`, `/p1/status` | status public; diagnostics auth — verify role in ops |
| Backups | Full DB copies | Restrict filesystem ACLs |

RBAC: roles `admin` / `operator` / `viewer` in `phase1_auth.py`; mutating routes require admin/operator; users admin-only.

---

## C. API security testing (defensive / automated evidence)

| Check | Evidence | Result |
|-------|----------|--------|
| Auth required | `test_phase1_auth.py`, compat handler | Present |
| Invalid/missing bearer | returns 401 messages | Present |
| Role gates | viewer blocked from MUTATING | Present |
| Audit redaction | `test_audit_redaction.py` | Present |
| SQL injection | parameterized sqlite3 / SQLAlchemy usage patterns | Favorable static review; no dedicated fuzz suite |
| Rate limiting | — | **Not verified / likely absent** |
| Security headers | — | **Not fully audited** |
| CORS | local same-origin serving | Low for intended deploy |
| Public `/p1/status` | intentional | Info |

Manual offensive API fuzzing against Pi **not performed**.

---

## D. Database security

| Topic | Finding |
|-------|---------|
| Physical SQLite path | `/var/lib/trustedge/physical-phase1.sqlite` — protect with root/service ACLs on Pi |
| Query style | `PhysicalStorage` uses parameterized SQL | Good |
| Docker Postgres ports | published per compose — lab local only; do not expose to WAN |
| Privileges | lab credentials in env | Keep lab-only |
| Backups | online backup recommended | Avoid world-readable copies |

---

## E. Network and container security

| Topic | Finding |
|-------|---------|
| Default bind | `TRUSTEDGE_BIND=127.0.0.1` in `.env.example` | Good |
| Lab bind | `TRUSTEDGE_LAB_BIND=1` publishes API in lab | Expected for demo; isolate Docker |
| Host networking | not required for standard lab | Prefer bridge nets |
| Privileges / caps | not fully enumerated this pass | Review compose `cap_add` if any on change |
| Plane separation | Docker 172.20/21 vs physical 192.168.10 | Critical operational control |
| LIVE enforcement | must remain off | Safety |

---

## F. Privacy and minimization

| Question | Answer |
|----------|--------|
| Full packet payloads retained? | Design: **no** — reduce to metadata (`store=False`) |
| Credentials in features? | Features are counts/ports/sizes/entropy — not passwords |
| Device identifiers retained? | Yes — MAC/IP necessary for trust identity |
| Sensitive logs | Prefer redaction; verify journal policies on Pi |

---

## G. Findings register

### SEC-01 — lab/.env.bak not ignored
- **Severity:** High (accidental commit risk)
- **Impact:** Lab API/JWT/admin secrets could enter git
- **Reproduction:** `git status --short lab/.env.bak` → `??`; `git check-ignore` → not ignored
- **Remediation (proposed):** add ignore rule; delete bak or store outside repo; rotate lab secrets
- **Implemented:** No

### SEC-02 — HTTP JWT on LAN
- **Severity:** Medium (threat-model dependent)
- **Impact:** Token theft on hostile LAN
- **Remediation (proposed):** TLS termination or strict management VLAN
- **Implemented:** No

### SEC-03 — Public /p1/status
- **Severity:** Informational
- **Impact:** Coarse readiness disclosure
- **Remediation:** keep; avoid putting secrets in status payload (verify periodically)
- **Implemented:** N/A

### SEC-04 — No CI secret scanning
- **Severity:** Medium
- **Impact:** regressions land unnoticed
- **Remediation (proposed):** add gitleaks in CI when CI exists
- **Implemented:** No (no CI found)

### SEC-05 — Rate limiting absent (UNVERIFIED absence)
- **Severity:** Low/Medium
- **Impact:** online guessing if exposed
- **Remediation (proposed):** fail2ban/nginx limits or app throttle
- **Implemented:** No

---

## Verification tests related to security

- `tests/test_audit_redaction.py` — PASS (included in suite)
- `tests/test_backend_hardening.py` — PASS (included)
- `tests/test_phase1_auth.py` — PASS (included)

---

## Data leakage verdict

No evidence in this pass that full payloads are persisted by design. Primary leakage risks are **credential files on disk**, **LAN JWT theft**, and **operator error mixing planes / committing env backups**.
