# TrustEdge Docker Compose lab

Local evaluation topology matching Phase 1 LAN/WAN addressing, running the **Phase 2** gateway backend.

| Layer | Source |
| --- | --- |
| Device + WAN containers | Phase 1 Compose layout (`172.20.0.0/24` / `172.21.0.0/24`) |
| Firewall / detection / policy / API | Phase 2 `trustedge` package |
| Pi production | Native systemd/nft — see `deployment/raspberry-pi/` and `docs/PI_DEPLOYMENT.md` |

Intentionally omitted from Phase 1 Compose: MailHog/SMTP, Supabase, and firewall→cloud telemetry uploads. `wan-sink` keeps destination `172.21.0.11` for camera/thermostat/printer traffic generators without any TrustEdge upload worker.

## Networking contract

- Two bridges: devices on **lan** only; webserver/wan-sink/dns on **wan** only; **firewall on both**.
- Devices **must** default-route via `172.20.0.2` (firewall), not Docker’s `172.20.0.1` host bridge.  
  `ensure_gateway.sh` enforces this (watchdog). If devices keep `*.1`, Linux hosts can forward LAN↔WAN **around** TrustEdge and capture sees nothing.
- Never use `localhost` for peers.
- Firewall publishes API on `0.0.0.0:8080` only when `TRUSTEDGE_LAB_BIND=1`.
- Devices wait for firewall **healthcheck** before starting.

Prove the path (tcpdump + counters on the firewall LAN iface):

```sh
./scripts/prove_firewall_path.sh
```

## Prerequisites

- Docker Desktop (or Docker Engine + Compose)
- A lab API token of at least 24 characters
- Free Docker address space for `172.20.0.0/24` and `172.21.0.0/24`

## Operator quick start (new users)

Prefer the step-by-step demo guide: [`DEMO_OPERATOR_GUIDE.md`](DEMO_OPERATOR_GUIDE.md).

| Goal | Command (from `lab/`) |
|------|------------------------|
| Start without wiping DB | `bash scripts/prepare_mac_demo.sh` |
| Status (read-only) | `bash scripts/lab_status.sh` |
| Enroll five devices | `export TRUSTEDGE_API_TOKEN=…` then `bash scripts/enroll_lab_devices.sh` |
| Path smoke test | `bash scripts/comm_smoke_test.sh` |
| Prove capture path | `bash scripts/prove_firewall_path.sh` |
| Stop (keep volumes) | `docker compose down` |
| Stop + wipe lab volumes | `docker compose down -v` (**destroys lab history**) |

## Start

From this `lab/` directory:

```sh
# First time: put secrets in lab/.env (gitignored). Example generation:
export TRUSTEDGE_API_TOKEN="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
export TRUSTEDGE_ADMIN_PASSWORD='lab-admin-password'
echo "$TRUSTEDGE_API_TOKEN" > .env.token   # local only; gitignored

docker compose up --build -d
# Wait until: docker inspect -f '{{.State.Health.Status}}' trustedge-lab-firewall  → healthy
./scripts/enroll_lab_devices.sh
./scripts/lab_status.sh
./scripts/comm_smoke_test.sh
```

Preserving existing lab Postgres/device state on macOS:

```sh
bash scripts/prepare_mac_demo.sh
```

Optional live three-window ML downgrade (real capture inside the lab):

```sh
python3 -u ./scripts/live_three_window_validate.py
```

Dashboard / API (expected):

- http://127.0.0.1:8080/ — Phase 2 console  
- http://127.0.0.1:5001/phase1 — Phase 1 UI (Docker Simulation mode)  
- `GET /status` → JSON with `ready` / `capture_ok` when healthy  

## Stop

```sh
docker compose down
# optional: also drop persisted lab volumes (NOT the Pi physical SQLite)
docker compose down -v
```

## Scenarios (frozen policy)

| Scenario | Observable result | Notes |
|----------|-------------------|-------|
| Enrollment | Devices start **CAUTIOUS** | Unknown IPs denied until enrolled |
| Baseline learning | After 50 eligible windows → model ready | Lab may use `TRUSTEDGE_WINDOW_SECONDS=5` |
| Soft ML downgrade | 3 consecutive score ≥ 0.70 windows → one tier down | Streak policy unchanged |
| Hard rule | Immediate trust **0.1** + **QUARANTINE** | SYN_FLOOD / VOLUME / PORT_SCAN |
| Quarantine sticky | No automatic climb out of Q | Operator lift only |

## Behaviour notes

- Unknown devices remain denied until enrolled; enrollment starts **CAUTIOUS**.
- Expected destinations for lab devices are `172.21.0.10` (webserver) and `172.21.0.11` (wan-sink).
- Detection window **count** is Phase 1’s 50-window baseline. Lab may set `TRUSTEDGE_WINDOW_SECONDS=5` for wall-clock only; production / physical default remains **60s**.
- Hard-rule hits force trust to 0.1 and quarantine immediately.
- This lab exercises container routing and Phase 2 live capture/policy. It is not a substitute for Pi commissioning.
- **Isolation:** never enroll `192.168.10.*` into lab Postgres; physical observation uses host SQLite on the Pi.

## Troubleshooting (short)

| Error / symptom | What to do |
|-----------------|------------|
| `lab_status.sh` → docker daemon fail | Start Docker Desktop |
| firewall not healthy | `docker compose logs --tail 100 firewall postgres` |
| enroll 401 | Export the same `TRUSTEDGE_API_TOKEN` used by the firewall container |
| Smoke test default-via fails | Gateway watchdog / `ensure_gateway.sh` — recreate device containers |
| No packets scored | Confirm devices route via `172.20.0.2`, not `172.20.0.1` |
