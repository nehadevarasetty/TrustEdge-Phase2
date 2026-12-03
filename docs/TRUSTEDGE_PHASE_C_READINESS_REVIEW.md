# TRUSTEDGE — PHASE C READ-ONLY COMMISSIONING READINESS REVIEW

**Review window (UTC):** 2026-11-14T11:09:00Z (approx)  
**Authorization:** Explicit Phase C — **read-only** review of local release package + existing Pi state  
**Pi mutations / install / deploy / export / train / commit:** **NONE**

---

## Final verdict

# **CONDITIONAL — SPECIFIC BLOCKERS REMAIN**

This review does **not** authorize physical commissioning, deploy, export enablement, or scoring go-live.

---

## Check counts

| Result | Count |
|--------|------:|
| **PASS** | **22** |
| **FAIL** | **2** |
| **NOT VERIFIED** | **8** |

**FAIL (compatibility, not live safety breach):**

1. Local sklearn **1.6.1** ≠ Pi runtime sklearn **1.9.0** (exact-match policy).  
2. Cross-version prediction parity **not possible** under current constraints (missing isolated 1.9.0 env + install auth).

No critical live safety breach found (export OFF by absence; physical evaluator not installed; no evaluator `CAP_NET_ADMIN`).

---

## Local evidence vs live Pi evidence

| Plane | What was inspected |
|-------|--------------------|
| **Local** | Release pin hashes; `physical_phase1/*` gate + evaluator; `host_capture/config.py`; systemd example unit; Stage 6.4 reports/tests; Phase B/B.1 docs; lab entrypoint source |
| **Live Pi (SSH read-only)** | Hostname/model/arch; `trustedge-runtime` state; env keys (no secret values); capabilities on Phase 2 process; sklearn/numpy versions; absence of phase1 integration/evaluator/export; backup nft SHA |

---

## 1. Phase B / B.1 backup evidence

### Local report

| Check | Result | Evidence |
|-------|--------|----------|
| `docs/TRUSTEDGE_PHASE_B_BACKUP_COMPLETION_REPORT.md` present | **PASS** | File present; original Phase B + B.1 addendum preserved |
| Backup path cited | **PASS** | `/var/backups/trustedge-predeploy/trustedge-predeploy-20261114T103542Z/` |
| B.1 nft path / size / SHA in report | **PASS** | `meta/nft-ruleset.txt`; 8348 bytes; `2467c8fb986c0a9b9ec799bb4447620db2411b4325938a8cbf8e9d6d127f9135` |
| Full Phase B `MANIFEST.sha256` re-verified this session | **NOT VERIFIED** | B.1 correctly did not re-assert 8156-file check; Phase C also did not re-run full `sha256sum -c` |

### Live Pi

| Check | Result | Evidence |
|-------|--------|----------|
| Same backup directory exists | **PASS** | Only child under `/var/backups/trustedge-predeploy/` |
| `meta/nft-ruleset.txt` nonempty | **PASS** | 8348 bytes |
| SHA-256 matches B.1 report | **PASS** | `2467c8fb…9135` |
| Capture log present | **PASS** | `meta/nft-ruleset.B1-CAPTURE.txt` (nft_exit=0; firewall_changes=NONE) |

---

## 2. Frozen Phase 1 hashes (eight files)

Expected digests from `evidence/stage6_4/PIN_HASHES.txt`. Rechecked locally with `sha256sum -c`:

| File | SHA-256 | Result |
|------|---------|--------|
| `artifacts/phase1-release-pin/trustedge/detection.py` | `01fa5d2fb926d16445ff970af44bf8ddb84c883e85cd566f8e0a26a25edee720` | **PASS** |
| `…/simulation.py` | `41c82572add8d79e3ea2479891b2c190a1a9f375e81c9e90ed151851525b8fc4` | **PASS** |
| `…/trust.py` | `dce7ee464a4725c108578e82ff40e55db109000fc39ef2151e6c5edccb75bbfa` | **PASS** |
| `…/features.py` | `4a7a030f7b0d587a41bc5a3df0d3f8355c4364c5df3fa55020418ea59d7f8845` | **PASS** |
| `…/signatures.py` | `05b94aee795c5f0c6cfc0a96a4ac3e1de20fe8caa7f38de4dbb31166de3b5a96` | **PASS** |
| `…/service.py` | `8849b0115491bf4d79b6057133ca1e0f975c5e3064980e14d1b1d64e3660277c` | **PASS** |
| `…/registry.py` | `ab420ad788bd4f897db6cba0c0c3ea06fb30acd0b8cbcea28360260be84539b7` | **PASS** |
| `…/storage.py` | `b708d6fe361fda780dc3884606f5d26feaaa10467b661e2e049ea7037bd2ef22` | **PASS** |

**Live Pi pin tree:** `/opt/trustedge-phase1-integration` **absent** → pin hashes on Pi **NOT VERIFIED** / N/A (package not deployed).

---

## 3. Model compatibility gate — design and call paths

### Source files / functions inspected

| File | Functions / symbols |
|------|---------------------|
| `physical_phase1/model_compat.py` | `require_exact_sklearn_version`, `assert_bundle_metadata`, `load_validated_physical_bundle`, `ModelCompatError` |
| `physical_phase1/storage.py` | `load_model_record` (returns `sklearn_version` **before** deserialize), `save_model` |
| `physical_phase1/evaluator.py` | `_admit_complete`, `_process_device`, `_model_rejected` |
| `artifacts/phase1-release-pin/trustedge/detection.py` | `validate`, `score`, `train_if`, `train_ae` |
| `tests/test_stage64_model_compat_and_entrypoint.py` | Unit + evaluator fail-closed coverage |

### Sole physical ML scoring path (local package)

```text
Window COMPLETE
  → PhysicalEvaluator._admit_complete
      → _process_device
          → (learning) train_if + version stamp check + save_model
          → (scoring) storage.load_model_record
                → load_validated_physical_bundle   ← GATE (metadata → pickle → bundle → pin validate)
                → detection.score(bundle, features)  ← only after gate returns
                → optional train_ae on already-gated bundle + version re-check before save
      → on ModelCompatError: set _model_rejected[mac]; upsert degraded/model_ready=0;
                              return WITHOUT trust / streak / tier / scored-history writes
      → trust_mod.evaluate + record_window(..., 'scored') ONLY when score_val is not None
```

**Gate call path confirmation:** Every physical ML `detection.score` invocation in `physical_phase1/evaluator.py` is preceded by `load_validated_physical_bundle`. No other `physical_phase1` caller of `detection.score` exists.

**Non-ML path (by design):** `detection.hard_rule_check` may return before the gate; it does not load model metadata. Not a sklearn-compat bypass.

### Fail-closed behaviours (local code review)

| Condition | Behaviour | Result |
|-----------|-----------|--------|
| Missing / empty / corrupt blob | `ModelCompatError` before score | **PASS** |
| Missing / malformed / mismatched metadata or bundle `sklearn_version` | Exact-match fail | **PASS** |
| Pin `validate()` rejection | Wrapped as `ModelCompatError` | **PASS** |
| Forbidden `origin` | Fail closed | **PASS** |
| Compat failure → trust / streak / tier / scored history | Not updated (`_admit_complete` early return) | **PASS** |
| Rejected MAC re-score | `_model_rejected` → `model_compat_rejected`; no silent score | **PASS** |
| Silent retrain after reject | Reject path sets `model_ready=0` but does **not** set `learning=True`; score path blocked while not learning | **PASS** |
| Train / AE save version mismatch | Raises `ModelCompatError` | **PASS** |

**Pi deploy of this gate:** **NOT VERIFIED** — `physical_phase1` not present on device.

---

## 4. scikit-learn 1.6.1 vs Pi 1.9.0

| Environment | Python | sklearn | numpy | scipy | joblib |
|-------------|--------|---------|-------|-------|--------|
| Local `.venv` | 3.11.18 | **1.6.1** | 2.4.6 | 1.17.1 | 1.6.0 |
| Pi `/opt/trustedge/.venv` | 3.13.5 | **1.9.0** | 2.5.2 | 1.18.0 | 1.5.3 |

| Finding | Result |
|---------|--------|
| Exact version match required by gate + frozen `detection.validate()` | **PASS** (policy clear) |
| Versions currently match across local pin validation env and Pi | **FAIL** |
| sklearn documents guaranteed IF/MLP pickle forward-compat 1.6.1→1.9.0 | **FAIL** as guarantee (prior Stage 6.3; unchanged) |
| Prediction numeric parity 1.6.1↔1.9.0 | **NOT VERIFIED** |

No packages installed/changed; no untrusted model artifacts loaded.

---

## 5. Prediction-parity test feasibility (local, isolated)

**Can an approved isolated parity test be performed right now with exact pinned envs and available artifacts?**  
**No.**

### Missing / blocking items

1. **No disposable sklearn 1.9.0 environment** locally (`/tmp/te-sk*` absent).  
2. **No local Python 3.13** interpreter (`python3.13` not found) to mirror Pi runtime Python.  
3. **Install authorization required** to create `/tmp/te-sk161` + `/tmp/te-sk190` with pinned sklearn/numpy/scipy/joblib — Phase C forbids installs.  
4. **No checked-in dual-env parity harness outputs** under `evidence/` for 1.6.1↔1.9.0.  
5. Loading **Pi production / untrusted** model blobs is out of scope for this review.

### What is available today (insufficient alone)

- Local `.venv` with sklearn **1.6.1** and frozen pin tree.  
- Documented procedure in `docs/TRUSTEDGE_STAGE_6_3_COMPATIBILITY_SECURITY_REPORT.md` §5 (not executed).  
- Synthetic train/score possible **within 1.6.1 only** (does not prove Pi 1.9.0 parity).

---

## 6. Phase 2 independence and unchanged live state

| Check | Plane | Result | Evidence |
|-------|-------|--------|----------|
| `trustedge-runtime.service` active + enabled | Pi | **PASS** | `active` / `enabled`; `NRestarts=0` |
| No `TRUSTEDGE_PHASE1_EXPORT` in unit environment | Pi | **PASS** | Filtered `Environment=` keys — export var absent |
| Installed `pi_service.py` has 0 phase1_export refs | Pi | **PASS** | `grep -c` → 0 |
| `phase1_export.py` on Pi | Pi | **PASS** (absent = export path unavailable) | `find` empty |
| `/opt/trustedge-phase1-integration` | Pi | **PASS** (absent) | Expected pre-deploy |
| Physical evaluator process | Pi | **PASS** (none) | `pgrep` empty |
| Local `physical_phase1` does not import Phase 2 detection/nft | Local | **PASS** | `__init__.py` / package review |
| Local host export default fail-closed | Local | **PASS** | `host_capture/config.py` `phase1_export_enabled` |

Phase 2 AmbientCapabilities remain `CAP_NET_RAW` + `CAP_NET_ADMIN` on the **existing** host runtime (pre-existing Phase 2 enforcement plane). That is **not** the physical evaluator.

---

## 7. Physical evaluator — no firewall enforcement / no `CAP_NET_ADMIN`

| Check | Plane | Result | Evidence |
|-------|-------|--------|----------|
| Example unit omits `AmbientCapabilities=CAP_NET_ADMIN` / `CAP_NET_RAW` | Local | **PASS** | `deployment/raspberry-pi/trustedge-phase1-evaluator.service.example` comments + no AmbientCapabilities |
| Evaluator publishes `enforcement_available=False` / DB default 0 | Local | **PASS** | `evaluator.py`, `storage.py` |
| No nftables invoke path in `physical_phase1` | Local | **PASS** | Package grep; pin note in `pin.py` |
| Live evaluator unit installed | Pi | **PASS** (absent / not-found) | Cannot hold capabilities if not installed |
| Live evaluator process capabilities | Pi | **NOT VERIFIED** / N/A | No process |

---

## 8. Export default OFF; physical scoring blocked until compatibility

| Check | Plane | Result | Evidence |
|-------|-------|--------|----------|
| `TRUSTEDGE_PHASE1_EXPORT` default disabled | Local | **PASS** | `host_capture/config.py`; `phase1-export.env.example` = `0`; example unit `Environment=…=0` |
| Export env file on Pi | Pi | **PASS** | `/etc/trustedge/phase1-export.env` **absent** |
| Physical scoring on Pi today | Pi | **PASS** (blocked) | No evaluator, no integration tree, no export wire |
| Gate would block 1.6.1 models on Pi 1.9.0 after deploy | Local policy | **PASS** (by design) | Exact match required |
| Safe scoring go-live on Pi 1.9.0 with 1.6.1-trained models | — | **FAIL** / blocked | Version mismatch + parity NOT VERIFIED |

---

## 9. Related observation (not a Phase C objective, recorded)

Lab container `trustedge-lab-firewall` still shows `--database-url` / postgres URI on argv (**local** Stage 6.4 entrypoint fix not rolled to Pi). Credentials were **not** printed. Remains a separate authorized remediation item.

---

## Exact remaining blockers

1. **sklearn / stack mismatch** — local validation **1.6.1** vs Pi **1.9.0** (also Python 3.11 vs 3.13; numpy/scipy/joblib diverge).  
2. **Prediction parity NOT VERIFIED** — no isolated 1.9.0 env; installs forbidden in this phase.  
3. **Physical package not on Pi** — gate, evaluator unit, release pin, and host export wire undeployed (expected; still blocks commissioning).  
4. **Full Phase B manifest re-verify** not repeated in B.1/C (nft B.1 evidence **is** verified).  
5. **Lab argv credential hygiene** still live on Pi until authorized recreate (orthogonal but open).

---

## Authorization boundary

| Action | Authorized by Phase C? |
|--------|------------------------|
| This read-only review + report | Yes (completed) |
| Deploy / install / service change | **No** |
| Export ON / evaluator start / capture | **No** |
| Package install / env align / parity run | **No** |
| Enforcement / nft changes | **No** |
| Git commit / push | **No** |

---

## Safety confirmation

SSH used only for read-only inspection. No packages installed or upgraded; no Python/sklearn changes; no file copy/deploy; no service restart/reload; no packet capture or evaluator start; no network/firewall changes; no training; no export enablement; no credential rotation; no DB/config modification; no Git commit/push. No untrusted model artifacts loaded. No fabricated parity results.

**Stopped** after producing this report.
