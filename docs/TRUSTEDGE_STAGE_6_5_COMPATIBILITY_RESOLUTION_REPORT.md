# TRUSTEDGE — STAGE 6.5 COMPATIBILITY RESOLUTION REPORT

**Timestamp (UTC):** 2026-11-14T11:15:00Z (approx)  
**Scope:** Resolve sklearn 1.6.1 (local) vs 1.9.0 (Pi) blocker **without Pi changes**  
**Prior input:** `docs/TRUSTEDGE_PHASE_C_READINESS_REVIEW.md`  
**Pi installs / deploy / export / capture / Git:** **NONE**

---

## Final verdict

# **CONDITIONAL — COMPATIBILITY STILL UNVERIFIED**

**Selected strategy: C** — keep exact-version gating; require **on-runtime (Pi) training** of physical models after separately authorized deployment. Do **not** transfer 1.6.1-trained pickles to the Pi.

Cross-version prediction parity was **not** established (no matching local 3.13 + sklearn 1.9.0 environment). Exact-version gate remains enforced.

This does **not** authorize deploy, export ON, evaluator start, or Pi package changes.

---

## 1. Available Python environments (local inspection; no installs)

| Interpreter / env | Path | Version | sklearn | Notes |
|-------------------|------|---------|---------|-------|
| `python3` (default) | `/opt/homebrew/bin/python3` | 3.14.6 | — | System Homebrew |
| `python3.11` | `/opt/homebrew/bin/python3.11` | 3.11.18 | — | Available |
| `python3.12` | — | — | — | **Missing** |
| `python3.13` | — | — | — | **Missing** |
| `python3.14` | `/opt/homebrew/bin/python3.14` | 3.14.6 | — | Available |
| Project `.venv` | `…/trustedge-phase2-integration/.venv` | **3.11.18** | **1.6.1** | Only project venv |
| `/tmp/te-sk*` disposable | — | — | — | **Absent** |
| conda / pyenv | — | — | — | **Not present** |

Homebrew formulae present: `python@3.11`, `python@3.14` only (no `python@3.13`).

**Conclusion (Step 1):** An isolated **Python 3.13 + scikit-learn 1.9.0** environment is **not** available locally.

---

## 2. Available dependency versions

### Local release / validation env (`.venv`)

| Package | Version |
|---------|---------|
| Python | 3.11.18 |
| scikit-learn | **1.6.1** |
| numpy | 2.4.6 |
| scipy | 1.17.1 |
| joblib | 1.6.0 |

### Lock / pin files

| Artifact | Finding |
|----------|---------|
| `pyproject.toml` | `scikit-learn==1.6.1`; `requires-python = ">=3.10,<3.14"` |
| `requirements*.txt` / `uv.lock` / `poetry.lock` | **None** in repo root |
| `artifacts/phase1-release-pin/MANIFEST.json` | `"sklearn_version": "1.6.1"` |
| Installed wheel METADATA (`scikit-learn 1.6.1`) | `Requires-Python: >=3.9` (no upper bound stated; **does not prove** Pi 3.13 + 1.6.1 install safety) |
| pip cache | No usable inventory of `scikit-learn-1.9.0` wheels found for constructing an env without install |

### Live Pi runtime (SSH **read-only** confirm)

| Package | Version |
|---------|---------|
| Python | **3.13.5** |
| scikit-learn | **1.9.0** |

(Matches Phase C; reconfirmed this stage.)

---

## 3. Model lifecycle (source trace; no untrusted pickle loads)

### Training location

Physical Phase 1 models are **not** pre-shipped binaries in the release pin (no `.pkl` / `.joblib` under `artifacts/phase1-release-pin/`).

They are created at **runtime** during the evaluator learning path:

```text
baseline windows (≥50)
  → pin detection.train_if(vectors, device)
  → stamps sklearn_version=sklearn.__version__, origin='local_training'
  → pickle.dumps(protocol=5)
  → PhysicalStorage.save_model(mac, blob, sklearn_version=…, release_pin=…)
```

**Implication:** Compatible physical models are intended to be **trained under the evaluator’s runtime sklearn**, not transferred from the Mac 1.6.1 lab env. Lab/Docker Simulation SQLite is a **separate** plane from physical SQLite.

### Serialization / metadata

| Step | Location | Behaviour |
|------|----------|-----------|
| Stamp | `artifacts/phase1-release-pin/trustedge/detection.py` `train_if` | `sklearn_version=sklearn.__version__`, `origin='local_training'` |
| Persist | `physical_phase1/evaluator.py` `_process_device` | `pickle.dumps(bundle, protocol=5)` + `storage.save_model(..., sklearn_version=…)` |
| AE update | same + `detection.train_ae` | Re-checks bundle version == runtime before save |
| DB column | `physical_phase1/storage.py` | `models.sklearn_version` stored **beside** blob |

### Loading / compatibility / scoring / rejection

| Step | Location | Behaviour |
|------|----------|-----------|
| Metadata before deserialize | `storage.load_model_record` | Returns `blob` + `sklearn_version` without unpickle |
| Gate | `physical_phase1/model_compat.py` `load_validated_physical_bundle` | Exact metadata↔runtime match → `pickle.loads` → bundle version/origin → pin `validate()` |
| Pin validate | `detection.validate` | Fails if `bundle['sklearn_version'] != sklearn.__version__` |
| Score | `evaluator._process_device` | `detection.score` **only after** gate returns |
| Trust / tier | `_admit_complete` → pin `trust.evaluate` | Only when `score_val` is not None |
| Reject | `ModelCompatError` / `_model_rejected` | No trust/streak/tier/scored-history; no silent re-score |

**Exact-version gate: remains enforced** (not weakened in this stage; no code changes).

---

## 4. Strategy evaluation

| Option | Summary | Feasible this stage? | Assessment |
|--------|---------|----------------------|------------|
| **A** Align Pi → sklearn **1.6.1** | Requires Pi package/venv change; Python **3.13** + 1.6.1 not proven here | **No** (Pi installs forbidden; dependency/Python compatibility **not proven**) | Rejected for Stage 6.5 |
| **B** Validate release under isolated **3.13 + 1.9.0** | Needs disposable env + installs | **No** — Python 3.13 missing; sklearn 1.9.0 env missing; installs forbidden | Deferred (recommended later under separate auth) |
| **C** Keep exact gate; **retrain on approved runtime** after authorized deploy | Matches architecture (on-device `train_if`); no cross-version pickle transfer | **Yes** as policy/architecture resolution | **Selected** |

### Rationale for C

1. Physical models are **runtime-trained**, not release-shipped pickles — transferring Mac 1.6.1 bundles to Pi 1.9.0 would violate the exact-version gate by design.  
2. After separately authorized deploy onto the Pi’s existing 1.9.0 venv, learning stamps **1.9.0** and scoring stays same-version.  
3. Exact-version gating + pin `validate()` continue to block foreign/mismatched blobs.  
4. Does **not** claim 1.6.1↔1.9.0 pickle or prediction equivalence (unsupported without evidence).  
5. Avoids unauthorized Pi downgrades (A) and fabricated parity installs (B).

### What C does **not** prove

- Numeric / behavioural equivalence of IsolationForest / AE / trust outcomes under sklearn **1.9.0** vs the freeze-validated **1.6.1** environment. That remains **NOT VERIFIED** until a Strategy B parity suite is separately authorized.

---

## 5. Testing / parity evidence

### Matching environment for Pi parity?

**No** — therefore dual-env prediction-parity tests were **not** run.

### Why parity cannot be tested now

1. No local Python **3.13** interpreter.  
2. No virtualenv with scikit-learn **1.9.0**.  
3. No disposable `/tmp/te-sk190` (or equivalent) from prior stages.  
4. Stage rules forbid installing packages to manufacture a pass.  
5. Loading untrusted/production pickles is forbidden.

### Exact test evidence this stage

| Test | Result |
|------|--------|
| Cross-version feature / IF score / AE / trust / tier parity (1.6.1 ↔ 1.9.0) | **NOT PERFORMED** |
| Same-env 1.6.1 self-check (optional) | **Not used as parity substitute** (would not address Pi 1.9.0) |
| Untrusted pickle load | **Not performed** |

Prior Stage 6.4 unit evidence (gate fail-closed under local 1.6.1) remains valid for the **gate**, not for cross-version prediction parity.

**Parity established?** **No.**

---

## 6. Exact-version gate status

| Control | Status |
|---------|--------|
| `require_exact_sklearn_version` / `load_validated_physical_bundle` | **Enforced** (unchanged) |
| Pin `detection.validate()` version check | **Enforced** (frozen file unchanged) |
| Weakened to allow 1.6.1 models on 1.9.0 | **No** |
| Cross-version pickle compatibility claimed | **No** |

---

## 7. Remaining blockers

1. **Prediction / behavioural parity** of frozen algorithms under Pi sklearn **1.9.0** vs local **1.6.1** — still **NOT VERIFIED**.  
2. **No local 3.13+1.9.0** disposable env — blocks Strategy B until separately authorized install.  
3. **Physical package still undeployed** on Pi (Phase C) — Strategy C applies only **after** separately authorized deploy + export/evaluator sequencing.  
4. Optional later: if operators insist on **shipping** pre-trained physical models, either align environments (A/B with proof) or retrain on-device (C) — transfer without match remains **forbidden** by gate.

---

## 8. Explicit commissioning recommendation

| Question | Recommendation |
|----------|----------------|
| Ship / copy 1.6.1-trained physical pickles to Pi 1.9.0? | **No** |
| Downgrade Pi sklearn to 1.6.1 in this stage? | **No** (unauthorized; unproven on 3.13) |
| Proceed with deploy under exact gate + **on-Pi learning/retrain**? | **Allowed only under separate deploy authorization**, accepting that **1.9.0 behavioural parity vs 1.6.1 freeze is still unverified** |
| Before scoring go-live confidence upgrade? | Prefer separately authorized **Strategy B** parity suite (isolated 3.13 + sklearn 1.9.0, disposable pin copy, fixed seeded vectors) |
| Export / enforcement? | Remain **OFF** / disabled until later authorized phases |

**Commissioning posture:** Architecture-compatible path exists (**C**), but compatibility is **policy-resolved, not empirically parity-verified** → verdict stays **CONDITIONAL**.

---

## 9. Safety confirmation

- Frozen Phase 1 algorithm files **unchanged**.  
- No Pi installs or configuration modifications.  
- SSH used only for **read-only** version confirm.  
- No physical capture, evaluator deploy, export enablement, or enforcement.  
- No Git commit/push.  
- No production credential access; no untrusted pickle loads.  
- No packages installed locally.

**Stopped** after producing this report.
