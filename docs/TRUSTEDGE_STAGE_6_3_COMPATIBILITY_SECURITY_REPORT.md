# TRUSTEDGE — STAGE 6.3  
## Frozen Model Compatibility and Runtime Security Audit

**Timestamp (UTC):** 2026-11-14T10:07:02Z  
**Scope:** Local-only (no Pi SSH, no installs, no source/model/config mutation, no credential rotation)  
**Verdict:** **CONDITIONAL — SPECIFIC VALIDATION REMAINS**

---

## Executive summary

1. **scikit-learn:** Frozen Phase 1 **code** was validated against **1.6.1**. The Pi runtime venv reports **1.9.0**. There is **no documented forward-compatibility guarantee** for pickled sklearn estimators across those versions. Local dual-environment prediction parity was **not performed** (installing 1.9.0 is forbidden in this stage).  
2. **Physical Phase 1 models** are **not** pre-shipped binary files in the release pin; they are **pickle protocol-5 bundles** created at train time (`IsolationForest` + `StandardScaler`, optional `MLPRegressor`) and stored in SQLite.  
3. **Credentials:** Docker/lab gateway launches with `--database-url` on **argv**, copied from `TRUSTEDGE_DATABASE_URL` in `lab/firewall/entrypoint.sh`. That is the root cause of process-list exposure. Remediation is designed below; **not applied** this stage.

---

## 1. Artifact inventory

### 1.1 Frozen Phase 1 release pin (`artifacts/phase1-release-pin/`)

| Item | Finding | Result |
|------|---------|--------|
| Pre-trained `.pkl` / `.joblib` model files in pin tree | **None present** | **PASS** (inventory complete: algorithms only) |
| Algorithm modules | `detection.py`, `features.py`, `trust.py`, `signatures.py`, `simulation.py`, `service.py`, `registry.py`, `storage.py`, `policy.py` | Hashed in `MANIFEST.json` |
| Manifest training env | `"sklearn_version": "1.6.1"` in `MANIFEST.json` | **PASS** (recorded) |
| Runtime serialization format (when models exist) | `pickle.dumps(..., protocol=5)` / `pickle.loads` in pin `detection.py` and `physical_phase1/evaluator.py` | **PASS** (format identified from source) |
| Estimator types (from source, not deserializing blobs) | `sklearn.ensemble.IsolationForest`, `sklearn.preprocessing.StandardScaler`, `sklearn.neural_network.MLPRegressor` | **PASS** |
| Physical SQLite model blobs on this workstation | No production `physical-phase1.sqlite` in scope for this audit | **NOT VERIFIED** (no disposable physical DB inspected) |

**Training-version stamping (code):** `train_if()` writes `sklearn_version=sklearn.__version__` and `origin='local_training'` into the bundle dict before pickle.

**Load-time gate (Docker/lab Phase1Detector path):** `validate()` raises if `bundle['sklearn_version'] != sklearn.__version__` (`detection.py:279-280`).

**Physical evaluator path:** loads via `pickle.loads` and calls `detection.score` **without** calling `validate()` (`physical_phase1/evaluator.py:392-399`). Cross-version pickle load is therefore **not hard-blocked** on the physical path — risk if foreign blobs are introduced.

No pickle payloads were executed/deserialized in this audit.

### 1.2 Phase 2 host-runtime joblib artifacts (separate plane)

Located under `trustedge-phase2-nihaarika/artifacts/runtime-candidate-d-v1/` (and identical `portable_bundle/` copies). **Metadata-only** inspection (size + SHA-256 + file head hex). Estimator classes **not** confirmed by deserialization → class identity **NOT VERIFIED** beyond loader code expectations (`IsolationForestBaseline` / `AutoencoderBaseline`).

| File | Size | SHA-256 |
|------|------|---------|
| `isolation_forest.joblib` | 853086 | `97edef26156a1cb760229bbc91afedbea50cb3a14403348b07168a2da6d312d5` |
| `autoencoder.joblib` | 27234 | `a8bf0a70d6b2bee62e3a50b14b642e3dec9a67786694221a7359848b0f7c9920` |
| `preprocessing/scaler.joblib` | 919 | `47a23cb4983beeb085cef1bfb645fef8e2be3f9ec4cbf370d1a427308d9250c3` |

Head bytes begin with pickle protocol markers (`80 05 …`); treated as **joblib/pickle-serialized** objects.  
Calibration JSON records TrustEdge calibration schema versions (`trustedge-score-calibration-v1`) but **do not record scikit-learn training versions** → training sklearn for Phase 2 joblib artifacts is **NOT VERIFIED** from metadata alone.

Phase 2 artifacts are **out of scope for physical Phase 1 deploy**, but are inventoried because they coexist on the Pi host runtime.

---

## 2. Training-version evidence

| Source | Evidence | Result |
|--------|----------|--------|
| Pin `MANIFEST.json` | `sklearn_version: "1.6.1"` | **PASS** |
| Pin `detection.py` `train_if` | Stamps runtime `sklearn.__version__` into each new bundle | **PASS** |
| Pin `validate()` | Exact string equality required for import path | **PASS** (strict) |
| Physical evaluator | Persists `sklearn_version` column + pin JSON; does not enforce `validate()` on score path | **FAIL** (weaker gate than pin Detector) for cross-version safety |
| Phase 2 joblib calibration JSON | No sklearn version field found | **NOT VERIFIED** |
| Official sklearn persistence policy | Cross-version unpickle **unsupported**; `InconsistentVersionWarning` documents risk | **PASS** (policy cited; no forward-compat guarantee) |

---

## 3. Dependency comparison

| Component | Local integration `.venv` (pin validation) | Pi runtime venv (Phase A report) | Delta |
|-----------|--------------------------------------------|----------------------------------|-------|
| Python | **3.11.18** | **3.13.5** | Major minor diverge |
| scikit-learn | **1.6.1** | **1.9.0** | **Mismatch** |
| NumPy | **2.4.6** | **2.5.2** | Mismatch |
| SciPy | **1.17.1** | **1.18.0** | Mismatch |
| joblib | **1.6.0** | **1.5.3** | Mismatch |

Successful **imports** on the Pi (Phase A) prove library presence only — **not** model or prediction parity (**PASS** as import fact; **FAIL** as compatibility proof).

---

## 4. Compatibility analysis

| Question | Answer | Result |
|----------|--------|--------|
| Do frozen pin algorithms document forward-compat for pickle across 1.6.1→1.9.0? | **No** — they enforce exact version on `validate()` | **FAIL** for loading 1.6.1-trained pickles on 1.9.0 |
| Can physical Phase 1 train fresh on Pi 1.9.0? | Technically yes (stamps 1.9.0); behavior vs 1.6.1-validated simulation **unproven** | **NOT VERIFIED** |
| Does sklearn guarantee IsolationForest/MLPRegressor pickle forward compat? | **No** (official persistence / `InconsistentVersionWarning` guidance) | **FAIL** as guarantee |
| Is Phase 2 joblib load on Pi 1.9.0 proven safe? | Not inspected via deserialize; separate risk plane | **NOT VERIFIED** |
| Does import success equal compatibility? | **No** | Recorded |

**Counts (sections 1–4 checks):** PASS **12** · FAIL **4** · NOT VERIFIED **7**

---

## 5. Prediction parity tests

### Status: **NOT PERFORMED**

**Reason:** A disposable scikit-learn **1.9.0** environment is **not** available locally, and this stage **forbids** installing/upgrading packages. Fabricating parity numbers is prohibited.

### Authorized later procedure (exact steps — do not run without separate approval)

1. Create an isolated disposable venv (does not touch Pi or project `.venv`):  
   `python3.11 -m venv /tmp/te-sk161 && python3.13 -m venv /tmp/te-sk190` (or matching Pi Python if parity must include 3.13).  
2. **Only after install authorization:** pin `scikit-learn==1.6.1` (+ matching numpy/scipy/joblib) in `/tmp/te-sk161`; pin `scikit-learn==1.9.0` (+ Pi-reported numpy/scipy/joblib) in `/tmp/te-sk190`.  
3. Copy **disposable** pin tree to `/tmp/te-pin` (never mutate `artifacts/phase1-release-pin`).  
4. In each env, import pin `train_if` / `score` only from the disposable copy; train on a **fixed** 50×14 float matrix (seeded); serialize with `pickle.dumps(protocol=5)` to `/tmp/te-bundle-*.pkl`.  
5. Cross-load attempts: load 1.6.1 bundle under 1.9.0 and reverse; record exceptions/`InconsistentVersionWarning`.  
6. Same-version score: fixed feature vectors; compare IF scores and AE suppress flags with stated absolute tolerance (recommend ≤ 1e-6 for floats unless documented otherwise).  
7. Destroy `/tmp/te-*` copies; leave originals untouched.  
8. Record commands + outputs in a new evidence folder under separate authorization.

---

## 6. Credential exposure root cause

### Confirmed mechanism (local source)

| Step | Location | Behaviour |
|------|----------|-----------|
| 1 | `lab/docker-compose.yml` / `lab/docker-compose.postgres.yml` | Sets container env `TRUSTEDGE_DATABASE_URL=postgresql+psycopg://…:${TRUSTEDGE_PG_PASSWORD}@…` from Compose variable substitution |
| 2 | `lab/.env` / `lab/.env.example` | Supplies `TRUSTEDGE_PG_PASSWORD` (values **not** reproduced here) |
| 3 | `lab/firewall/entrypoint.sh:119-121` | **`ARGS+=(--database-url "$TRUSTEDGE_DATABASE_URL")`** then `exec python -m trustedge "${ARGS[@]}"` |
| 4 | `trustedge/__main__.py` | Accepts `--database-url` CLI flag |

**Root cause:** The lab firewall entrypoint **intentionally copies the full database URL (including password) onto process argv**. Any `ps`/`/proc/*/cmdline` reader can observe it — matching the Phase A process listing.

**Also feasible today (already partially used):** keep URL only in the process environment (`TRUSTEDGE_DATABASE_URL`); `__main__.py` already falls back to that env var when the flag is omitted.

### Logs / reports

| Risk | Assessment |
|------|------------|
| entrypoint echoes | Prints that PostgreSQL URL is used; does **not** echo the URL string itself in the reviewed lines |
| Compose files | Reference `${TRUSTEDGE_PG_PASSWORD}` — secret via env file, not hardcoded in compose |
| Local `lab/.env` | Present on workstation; treat as **sensitive** (do not commit; rotate under approval) |
| Phase A report | Credential redacted (correct) |

### Credentials that may require rotation (names only)

- PostgreSQL password backing `TRUSTEDGE_PG_PASSWORD` / embedded in `TRUSTEDGE_DATABASE_URL` for the lab/Docker TrustEdge gateway observed on the Pi.  
- Any reuse of that password elsewhere (unknown — **NOT VERIFIED**).

**No credentials were printed, copied, or rotated in this stage.**

---

## 7. Credential remediation recommendation (design only)

### Target design

1. Remove `ARGS+=(--database-url "$TRUSTEDGE_DATABASE_URL")` from `lab/firewall/entrypoint.sh`.  
2. Rely on environment-only `TRUSTEDGE_DATABASE_URL` (already supported by `__main__.py`).  
3. Ensure Compose continues to inject the env var into the container; prefer Docker secrets / file-backed env with `0400` ownership for production-like labs.  
4. Add a regression test: process cmdline must not contain `postgresql+psycopg://` password material (pattern check without storing secrets).  
5. Scrub historical logs/backups that may have captured argv (inventory under approval).

### Approval gates (explicit)

| Gate | Action | Status this stage |
|------|--------|-------------------|
| G1 | Authorize entrypoint change (no argv URL) | **Not authorized / not done** |
| G2 | Authorize credential **rotation** on Pi lab Postgres | **Not authorized / not done** |
| G3 | Authorize container recreate / service restart to pick up new secret | **Not authorized / not done** |
| G4 | Authorize commit of entrypoint fix | **Not authorized / not done** |

Do **not** rotate or restart until G2–G3 are explicitly granted.

---

## 8. Remaining uncertainty

1. Numerical parity of `IsolationForest` / `MLPRegressor` between 1.6.1 and 1.9.0 on identical data — **NOT VERIFIED**.  
2. Whether Pi Phase 2 joblib models were trained under a sklearn version compatible with 1.9.0 — **NOT VERIFIED** (no deserialize).  
3. Whether lab DB password is reused outside lab Compose — **NOT VERIFIED**.  
4. Whether physical evaluator should call `validate()` before `score` — design gap identified; **not modified** this stage.  
5. Python 3.11 vs 3.13 interaction with pin code — import likely OK; full behavioural parity **NOT VERIFIED**.

---

## 9. Recommended runtime strategy

### Choice: **3. Block model deployment pending further validation**

**Technical reasons:**

- sklearn does **not** guarantee cross-version pickle compatibility; 1.6.1→1.9.0 is unsupported territory.  
- Pin `validate()` would **reject** loading 1.6.1-tagged bundles on 1.9.0.  
- Fresh on-device training on 1.9.0 avoids that gate but **does not** prove equivalence to the 1.6.1-validated Phase 1 behaviour used in local freeze evidence.  
- Dual-env parity tests were **not** run (install forbidden).

**Risks if ignored:** silent score drift, broken AE suppression, false quarantine signals (Phase 2) or false physical trust tiers, or hard failures on import paths that call `validate()`.

### Paths after authorized validation (future)

| If parity suite PASSES on disposable 1.9.0 | Then strategy **1** (retain Pi 1.9.0) may be accepted for **on-device-trained** physical models only. |
| If parity FAILS or cannot be run | Prefer strategy **2**: authorize aligning the **physical evaluator** environment to **1.6.1** (and matching numpy/scipy), without disturbing unrelated packages until approved. |

Phase 2 host-runtime joblib compatibility with 1.9.0 remains a **separate** validation track.

---

## 10. Phase B blockers

| # | Blocker | Blocks |
|---|---------|--------|
| B1 | sklearn 1.6.1 vs 1.9.0 prediction/train parity not demonstrated | Physical Phase 1 **model deploy / scoring go-live** |
| B2 | No authorized disposable dual-env parity run yet | Closing B1 |
| B3 | Credential-in-argv exposure unresolved (design only) | Security acceptance for lab gateway hygiene; **does not** by itself block Phase B **backup planning** |
| B4 | Physical `validate()` gap on evaluator score path | Hardening before trusting foreign model blobs |

**Phase B backup planning:** may proceed under separate authorization (export remains OFF; no model deploy).  
**Phase C/D model or export enablement:** blocked until B1 resolved and credentials remediation gated.

---

## Files modified / created this stage

| Action | Path |
|--------|------|
| Created | `docs/TRUSTEDGE_STAGE_6_3_COMPATIBILITY_SECURITY_REPORT.md` |
| Modified | **None** |
| Deleted | **None** |
| Pi access | **None** |
| Installs / rotations / restarts / commits | **None** |

---

## Final verdict

# **CONDITIONAL — SPECIFIC VALIDATION REMAINS**

- Compatibility of frozen Phase 1 **behaviour** with Pi **sklearn 1.9.0** is **not verified**.  
- Credential argv exposure **root cause confirmed**; remediation **designed**, not applied.  
- Ready for **Phase B planning** (backup design, validation plan) only with eyes open on B1–B4.  
- **Not** ready to authorize physical model deployment or export enablement.

### Safety confirmation

No Pi access; no packages installed/changed; no source/models/DB/config modified; no secrets printed; no credential rotation; no service restarts; no Git commit/push; export remains OFF; enforcement remains disabled; frozen Phase 1 algorithms untouched.
