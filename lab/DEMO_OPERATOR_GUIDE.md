# Docker simulation — operator demonstration guide

Audience: a new operator who must show TrustEdge detecting and tiering **simulated** IoT devices without touching the physical Windows laptop or LIVE enforcement.

This guide uses only the Compose lab under `lab/`. It does **not** change Isolation Forest / hard-rule thresholds or tier streak policy.

---

## What you will demonstrate

| Scenario | What the audience sees | How it is produced |
|----------|------------------------|--------------------|
| A. Healthy lab path | Five devices online; traffic via firewall | Compose + enroll + smoke test |
| B. Learning → TRUSTED | Device climbs after enough clean windows | Wait / observe dashboard (lab windows often 5s) |
| C. Soft anomaly → CAUTIOUS | Trust drops one tier after 3 bad windows | Existing lab generators / live validate script |
| D. Hard rule → QUARANTINE | Immediate quarantine, trust ≈ 0.1 | Guest-phone scan style traffic / attack fixtures |
| E. Isolation | Docker `172.20/21` separate from physical `192.168.10` | Dashboard mode filter |

Physical Windows experiments are **out of scope** for this guide (see `docs/FINAL_EXECUTION_RUNBOOK.md`).

---

## One-time prerequisites

1. Docker Desktop (macOS) or Docker Engine + Compose (Linux).
2. Python 3.11+ on the host for enroll helpers.
3. Free address space for `172.20.0.0/24` and `172.21.0.0/24`.
4. A lab API token (≥24 characters) and admin password in `lab/.env` (never commit).

```sh
cd /path/to/trustedge-phase2-integration/lab
cp ../.env.example .env   # if you do not already have lab/.env — then edit secrets
# Ensure at least:
#   TRUSTEDGE_API_TOKEN=<24+ hex chars>
#   TRUSTEDGE_ADMIN_PASSWORD=<lab password>
#   TRUSTEDGE_LAB_BIND=1
# Optional for faster demos:
#   TRUSTEDGE_WINDOW_SECONDS=5
```

---

## Start (preserve data)

```sh
cd /path/to/trustedge-phase2-integration/lab
export TRUSTEDGE_API_TOKEN="$(grep '^TRUSTEDGE_API_TOKEN=' .env | cut -d= -f2-)"
bash scripts/prepare_mac_demo.sh
# or double-click scripts/start_lab_preserve_data.command on macOS
```

Expected:

- `firewall=healthy`
- Five device containers `running`
- Enroll lines print `registered` or `already present`

Status check:

```sh
bash scripts/lab_status.sh
# expect RESULT with fail=0
```

Dashboard:

- Phase 2 console: http://127.0.0.1:8080/
- Phase 1 UI: http://127.0.0.1:5001/phase1  
  Select **Docker Simulation** (not Physical).

---

## Observable results checklist

After enroll + ~1–2 minutes of generator traffic:

1. Overview shows five LAN devices (`172.20.0.10`–`.14`).
2. Network map shows LAN devices and WAN services.
3. Trust timeline / Normal·Bad counters move for active devices.
4. `bash scripts/comm_smoke_test.sh` ends with mostly OK (quarantined devices may fail HTTP by design).

---

## Stop controls

```sh
cd /path/to/trustedge-phase2-integration/lab
docker compose down          # stop; keep named volumes / DB
# ONLY if you intentionally wipe the lab DB (destroys simulation history):
# docker compose down -v
```

Do **not** run `docker compose down -v` on the Raspberry Pi physical SQLite path — Compose volumes are lab-only, but habit matters.

---

## Common errors

| Symptom | Likely cause | Fix |
|---------|--------------|-----|
| `docker daemon not reachable` | Desktop not running | Start Docker Desktop |
| firewall `unhealthy` / status curl 000 | Still booting or Postgres not ready | `docker compose ps`; wait; `docker compose logs --tail 80 firewall` |
| enroll HTTP 401 | Wrong/missing `TRUSTEDGE_API_TOKEN` | `export` token from `lab/.env` |
| Devices Up but no capture | Default route still `172.20.0.1` | Re-check `ensure_gateway.sh`; smoke test default-via lines |
| Port 8080/5001 in use | Another TrustEdge or app bound | Stop the other process or change publish ports deliberately |
| Mixed physical devices in Docker mode | Wrong dashboard filter | Switch to Docker Simulation mode |

---

## Safety

- Do not set `TRUSTEDGE_LIVE=1`.
- Do not create `/var/lib/trustedge/physical-enforcement.live`.
- Do not enroll `192.168.10.*` into the lab Postgres.
- Do not change `trustedge/detection.py` or `trustedge/trust.py` for demos.
