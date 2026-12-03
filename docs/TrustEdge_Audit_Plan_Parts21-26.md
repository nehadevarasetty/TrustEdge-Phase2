# TrustEdge Audit Plan — Parts 21–26

**Date:** 2026-12-02  
**Repository:** `trustedge-phase2-integration`  
**Mode:** Read-only inspection + safe isolated Mac tests only  
**Physical LIVE enforcement:** remains DISABLED  
**Source changes:** none without separate approval  
**Attacks / volume wipes / commits:** out of scope

---

## 1. Objectives

| Part | Deliverable | Approach |
|------|-------------|----------|
| 21 | Mac development & execution guide | Inspect README, START_HERE, lab/README, scripts; document verified commands |
| 22 | Testing & QA report | Inventory `tests/`; run safe unittest/pytest; coverage if available; skip Linux-nft / physical attacks |
| 23 | Security & data-leakage audit | Grep/config review; auth/RBAC code paths; redacted findings |
| 24 | Failure-mode manual | Architecture-derived FMEA + evidence from docs/tests |
| 25 | Release readiness | Integration matrix + decision from actual evidence |
| 26 | Master PDF update | Append Parts 21–26; link supporting PDFs |

## 2. Environment classification

| Environment | Allowed now | Forbidden now |
|-------------|-------------|----------------|
| Mac host + `.venv` | unittest/pytest, compileall, coverage, static secret scan | LIVE enforcement, physical attacks |
| Docker lab on Mac | Status checks if daemon up; compose up without `-v` only if approved later | `down -v`, host nft edits |
| Raspberry Pi SSH | Read-only health if reachable | Restarts needing sudo, LIVE, DB tier edits |
| Windows PowerShell | Document only | Auto-run attack scripts |

## 3. Inspection checklist (completed during this pass)

- [x] `pyproject.toml` Python/deps (3.10–3.13; sklearn 1.6.1; pytest optional)
- [x] No `package.json` / Node frontend toolchain (static HTML/JS)
- [x] `tests/` inventory (~45 test modules)
- [x] No `.github` CI workflows found
- [x] Lab compose + `prepare_mac_demo.sh` / `lab_status.sh`
- [x] `.env.example` placeholders
- [x] MailHog arm64 platform pin notes
- [ ] Execute safe local tests + coverage
- [ ] Security grep with redaction
- [ ] Generate MD/PDF deliverables

## 4. Safe test execution plan

```sh
# Mac terminal, repo root
.venv/bin/python -m compileall -q trustedge physical_phase1 host_capture tests
.venv/bin/python -m unittest discover -s tests -v
# Prefer also:
.venv/bin/python -m pip install -e '.[dev]' pytest-cov -q   # if needed
.venv/bin/pytest tests/ -q --tb=line \
  --ignore=tests/test_nft_linux.py \
  -k 'not nft'
```

**Expect skip:** `test_nft_linux.py` on macOS (Linux namespaces).  
**Do not run:** prepared physical attack scripts; Pi sudo restarts; `docker compose down -v`.

## 5. Security audit scope

- Hardcoded secrets in tracked files (report path + severity; **never print values**)
- `.env.example` placeholders vs real `.env` (gitignored)
- Compose published ports / bind addresses
- Auth on `/p1` vs public `/p1/status`
- Audit redaction tests (`test_audit_redaction.py`)
- Payload retention: metadata vs full packets
- Docker volume / SQLite permission guidance

## 6. Deliverable files

1. `docs/TrustEdge_Master_Technical_Documentation.{md,pdf}` (Parts 1–26)
2. `docs/TrustEdge_Testing_and_QA_Report.{md,pdf}`
3. `docs/TrustEdge_Security_and_Data_Leakage_Audit.{md,pdf}`
4. `docs/TrustEdge_Mac_Development_and_Deployment_Guide.{md,pdf}`
5. `docs/TrustEdge_Failure_Mode_and_Recovery_Manual.{md,pdf}`

## 7. Approval gates (not executed without you)

- Any source/config patch for security findings
- Docker lab bring-up if daemon was stopped and volumes risk is unclear
- Pi service restarts requiring sudo password
- Any physical attack / LIVE enforcement

---

*This plan is the control document for the Parts 21–26 documentation and audit pass.*
