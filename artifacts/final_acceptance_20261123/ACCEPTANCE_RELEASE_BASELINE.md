# TRUSTEDGE — Final End-to-End Acceptance & Release Baseline

**Verdict: PARTIAL**  
**When:** 2026-11-23 13:56–14:10 IST (UTC 08:26–08:40)  
**Target:** `http://192.168.31.19:5001/phase1` (Pi `rpi`)  
**Mutations:** None to working source/deploy. Read-only verification + one controlled SMTP probe to internal MailHog + local pytest.

---

## Platform acceptance result

| Area | Result | Notes |
|------|--------|-------|
| 1. Browser acceptance (both modes) | **PARTIAL** | Overview/Devices/Timeline/Tier/Map/Pipeline/Audit OK. **Anomaly Events UI sticks on “Loading…”** after mode switching (API OK). |
| 2. Docker simulation | **PASS** | 5/5 containers up; traffic gens active; fresh PG windows; cards/timeline correct. |
| 3. Physical observation | **PASS** | Evaluator PID unchanged; fresh COMPLETE; seq watermark advancing; trust-history growth; gateway exempt; enforcement off. |
| 4. MailHog | **PARTIAL** | Healthy, SMTP internal-only, UI localhost, controlled test delivered. **Prior inbox empty** (no volume; recreated). **Notify watermark file absent**; notify modules not mounted into firewall. |
| 5. Runtime safety | **PASS** | `TRUSTEDGE_LIVE` absent; enforcement live false; quarantine set empty; evaluator/runtime not restarted this session. Lab compose restarted at 13:55–13:59 (pre-acceptance deploy settle). |
| 6. Release baseline inventory | **PASS** | Hashes, counts, backups, limitations recorded below. |

**Overall: PARTIAL** — observation/safety/docker/physical pipelines are operational; release is blocked from full PASS by the Anomaly Events loading race and incomplete MailHog notification wiring.

---

## 1. Browser acceptance evidence

**URL:** `http://192.168.31.19:5001/phase1`  
**Auth:** admin JWT login succeeded.

### Docker Simulation
- Overview: Protected Assets **5**, baseline **5/5 COMPLETE**, no physical identity in banner.
- Devices: All (5) — Studio laptop, Living room camera, Hallway thermostat, Guest phone, Office printer (`172.20.0.0/24` only).
- Trust Timeline: after layout/resize, canvas non-blank (1178×843); five `(sim)` checkboxes; history API 200 with points; **0 duplicate** keys in 200-point histories.
- Tier Changes / Network Map / Pipeline / Audit: rendered; no JS exceptions hooked.
- Anomaly Events filter: docker devices only (no `192.168.10.*`).

### Physical Device Observation
- Banner: PHYSICAL, `enforcement unavailable`, IoT LAN `192.168.10.0/24`.
- Overview: Protected Assets **3**; baseline **2/2 physical IoT** complete.
- Devices: Gateway (OBSERVED/infra), Windows Test Laptop, Wi-Fi Router — no `172.20.0.*` cards.
- Trust Timeline: laptop + router plotted; Gateway checkbox disabled `(infra)`.
- Network Map: physical LAN nodes + evidence-backed edges (`last_seen` on laptop/router → internet).
- Pipeline Status: 3 devices; enforcement unavailable.
- Audit Log: rows present (includes historical lifts).

### Reproduced UI defect — Anomaly Events stuck loading

**Symptom:** After repeated mode switching / navigation, Anomaly Events shows device filters correctly and “Showing 109 eligible event(s).” but table remains **“Loading anomaly events…”**. CDP: `_anomalyLoading=true`, `anomalyData.length=0`, `_anomalyFetchGen` climbing (268→377) with no completion clear.

**API control:** `GET /p1/events/anomalies?observation_context=…` returns mode-scoped rows (docker 30, physical 106+; **0 gateway hits**). Direct `apiFetch` completes ~1s — backend healthy.

**Root cause:** In `phase1.html` `fetchAnomalyEvents()`, a superseded fetch hits:

```js
if (gen !== _anomalyFetchGen || mode !== dashboardMode) return;
```

and **returns without clearing `_anomalyLoading`**. Concurrent mode-switch + poll/refetch races leave the latest generation uncleared → permanent loading state. Stale hint text (“Showing 109…”) is also not reset when a new fetch starts.

**Minimal fix (do not deploy in this pass):**

```js
} finally {
  if (gen === _anomalyFetchGen) _anomalyLoading = false;
}
```

Clear `#events-limit-hint` when starting a fetch. Optionally coalesce in-flight fetches (single-flight) instead of generation storms.

---

## 2. Docker Simulation acceptance

| Device | Container | Windows (feature_windows) | Latest ts (UTC) | Tier / trust (API/PG) |
|--------|-----------|---------------------------|-----------------|------------------------|
| Studio laptop | Up | 300 | 2026-11-23 08:34:49 | TRUSTED ~0.9998 |
| Living room camera | Up | 300 | 08:35:52 | CAUTIOUS ~0.994 |
| Hallway thermostat | Up | 300 | 08:35:54 | TRUSTED ~0.9985 |
| Guest phone | Up | 300 | 08:35:53 | TRUSTED ~0.9998 |
| Office printer | Up | 300 | 08:35:51 | CAUTIOUS ~0.65 |

- Firewall/postgres/dns/webserver/wan-sink: **healthy**.
- Thermostat `traffic_gen.sh` active (sleep cadence observed via `docker top`).
- Traffic generators **not** adjusted this pass.
- Lab stack finished `trustedge-lab.service` start at **13:59:33 IST** (compose recreate began ~13:55).

---

## 3. Physical observation acceptance

| Check | Evidence |
|-------|----------|
| Evaluator PID | **1302** since **2026-11-20 22:54:17 IST**; `NRestarts=0` — **unchanged** |
| Status | `evaluator_status=degraded` (honest) |
| IPC | `ipc_failures: 52` (sticky; higher than prior “2 historical” note — not cleared; no evaluator restart) |
| Sequence watermark | Advancing (e.g. `watermark_seq` 222016 → 226368 in 30s; later **241024**) |
| COMPLETE windows | SQLite total **2093+**; laptop/router max `window_start` advancing (e.g. 1795422780) |
| Trust history | Laptop 57→63; Router 55→62 during acceptance |
| Gateway | `e8:03:12:06:19:dd` — `model_ready=false`, hist **0**, no endpoint anomaly events |
| Events | Sidecar count **108–109**; API physical anomalies laptop+router only |
| Topology | Physical edges with `last_seen` for laptop & router |
| Enforcement | `enforcement_live=false`, `enforcement_available=false`; plan `live_enabled=false`, `desired_quarantine_macs=[]` |

Runtime also logged `Phase 1 export degraded (socket_send_failed)` during lab firewall recreate — consistent with sticky degraded, Phase 2 continued.

---

## 4. MailHog acceptance

| Check | Result |
|-------|--------|
| Container healthy | Yes (`trustedge-lab-mailhog`) |
| SMTP publish | **1025 not on host**; only via Compose `db` network |
| UI bind | `127.0.0.1:8025` only |
| Existing messages | **total=0** after recreate (no persistent volume) |
| Controlled test | SMTP from firewall → mailhog:1025 **SENT_OK**; inbox **total=1** |
| External SMTP | Not configured; no external relay used |
| Watermark file | **`/var/lib/trustedge/physical-notify-watermark.json` absent** |
| App notify wiring | `notifications.py` / `physical_notify_watch.py` **not mounted** into running firewall; `trustedge-lab.service` uses only `docker-compose.yml` + `physical-phase1.yml` (MailHog overlay orphan); **no `TRUSTEDGE_SMTP_*` in firewall env** |

---

## 5. Runtime safety

| Check | Result |
|-------|--------|
| `TRUSTEDGE_LIVE` | **ABSENT** |
| Physical enforcement marker / live | `live_enabled=false`; no live activation |
| `nft` `inet trustedge quarantine_mac` | Set exists, **no elements** (empty) |
| Evaluator / runtime restarts | **None** this session (PID 1302/1303 since Nov 20) |
| Lab compose | Restarted **13:55–13:59 IST** (oneshot unit ActiveEnter 13:59:33) |
| DB / volume deletion | None performed; PG device rows + physical SQLite intact |
| Degraded honesty | Still reported `degraded` with ipc counter |

---

## 6. Automated tests (this workstation)

```
57 passed  — reliability-related suite
             (timeline, dashboard modes, physical anomalies/dashboard/timeline,
              notifications mail, window seconds, audit, bridge, storage, infra,
              attack isolation)

1 failed   — tests/test_physical_evaluator.py::SafetyTests::test_no_nftables_in_physical_evaluator_imports
             (string 'nftables' appears in a comment: "never mutates nftables here" —
              not a runtime import of nftables)
```

User-stated prior “28 passed” not re-pinned as a named job; current focused suite is **57 green** aside from the comment-string assertion.

---

## 7. API / database counts (snapshot)

**Docker PG**
- devices: **5**
- feature_windows: **1500** (300/device)
- trust_history: **247**
- detection_events: **10000**
- security_alerts: **23**

**Physical SQLite**
- COMPLETE windows: **~2093** (laptop ~570, router ~1080, gateway historical ~444)
- Anomaly events sidecar: **count=108**, `max_window_id≈4018+`

**Anomaly API (auth)**
- docker_simulation: **30** events, contexts pure docker, gateway **0**
- physical_observation: **106+** events, contexts pure physical, gateway **0**

**History duplicates:** 0 across sampled docker/physical histories (n=120–200).

---

## 8. SHA-256 inventory

### Deployed on Pi (`/opt/trustedge-phase1-dashboard` + lab compose)

| SHA-256 | Path |
|---------|------|
| dc3a20af2418458455bd2096d8e9d2469dcfba869a20360b66d683108ca0070f | static/phase1.html |
| 8b2ae51d9a4732186fe1d919ff4977e4d265e238c0a7b3100a0a3fca315e6145 | static/trust_timeline.js |
| 1f181e54c96b3cb75c85fcbf94084d08617b2e9e49629bbd1c6c9231a9280bdd | phase1_compat.py |
| ea8e034b6144f8c3c2f0fe00952827220b238dd2a7e6400686c006f4934511e1 | physical_phase1_views.py |
| 8e8755a5878aa0400a176b537f47aee053317e4aff9cb281361697f9773e8fb1 | notifications.py |
| e22e9048563ee3132704c2bdc31ea8d72fff424acb2c49478e84ccc4dc963233 | physical_notify_watch.py |
| 96e7f6bb75708e25bb61ffc0c6cc26138e324911293cbb9f6d7bde157ff061fd | storage.py |
| 3c71ad39df5b217c9df104780782eb1b5b3b48bc966fd1843605b51cb4b9ae08 | db/pg_storage.py |
| 3812cde3c9a47194feca54786db644e0eb913bfe6aef2c439ed15235a7416f3c | __main__.py |
| ce678d4c2eb7705cf73ae40ac88758287f1b6857e19722611de3e1f1411b8e12 | lab/docker-compose.yml |
| f887e071a520a279798ed6e40dec57601b2478dfcb13d2a37b2da8df9c53dad7 | lab/docker-compose.physical-phase1.yml |
| a8ac263b39351f3a61e4b07843c602b7b6d9597dcdb3058ccd5b2c1e0cc93bab | lab/docker-compose.mailhog.yml |
| 85f0c82512be1717a0fb9d06c088ddb9ec5898ac8ef3a75607a26681725b0209 | lab/firewall/entrypoint.sh |

### Workspace tree (matches deployed for UI/notify modules; drift noted)

| SHA-256 | Path | vs deployed |
|---------|------|-------------|
| same as above | phase1.html, trust_timeline.js, phase1_compat, physical_*, notifications, storage, __main__, compose ymls | match |
| e9b1adc2e02849e8c995ec401cc881b048dfcd848a81cabd60d2cdc84d859406 | trustedge/db/pg_storage.py | **DIFFERS** from deployed `3c71ad39…` |
| 28c73e5cb97b52198093feffe7420e9f38bf333a3d9f4640cff24038e8cbc52c | lab/firewall/entrypoint.sh | **DIFFERS** from deployed `85f0c825…` |
| 5aa7a1cda70a6a8a303ac4da724a75895cd6cb9be75cc1b8d97767dc8b74f970 | trustedge/api.py | (workspace; not separately hashed on dashboard tree earlier) |

Evidence copies: `artifacts/final_acceptance_20261123/`.

---

## 9. Backups & rollback locations

- `/var/lib/trustedge/reset-backup-20260828-091729/` (phase2 dashboard state snapshots)
- `/opt/trustedge-p1-stage/sysctl-backup-20261105T124439Z/`
- Physical plan rollback text: `nft flush set inet trustedge quarantine_mac`; env `TRUSTEDGE_PHYSICAL_ENFORCEMENT_*=0`
- PG migration provenance: `te_metadata.migrated_from_sqlite=/bak/lab.sqlite`
- Release pin: `/opt/trustedge-phase1-integration/artifacts/phase1-release-pin`

---

## 10. Remaining known limitations

1. **Anomaly Events loading race** (reproduced) — blocks clean browser PASS; minimal fix above.
2. **MailHog non-persistent** — inbox wiped on container recreate; no volume.
3. **Notification path incomplete on live firewall** — MailHog overlay not in `trustedge-lab.service`; SMTP env / notify mounts absent; watermark file never created.
4. **Evaluator sticky degraded** with `ipc_failures=52` and elevated `phase1_queue_full` — honestly reported; not auto-cleared.
5. **Gateway listed in anomaly device `<select>`** — no gateway event rows (API exclusion holds); filter UX still shows Gateway.
6. **Workspace ≠ deployed** for `pg_storage.py` and `entrypoint.sh` — do not assume local uncommitted diffs are live.
7. Lab compose restart at acceptance open briefly interrupted dashboard/export (expected settle; evaluator stayed up).

---

## Declaration

**PLATFORM ACCEPTANCE: PARTIAL**

Safe for continued observation/demo of Docker + physical pipelines with enforcement off. **Not** a full release PASS until Anomaly Events loading is fixed and MailHog notification watermark wiring is commissioned into the lab unit.
