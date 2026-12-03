# TrustEdge Phase 2 — System Architecture

## Why a Raspberry Pi

The Pi is the always-on **edge gateway** for the IoT LAN. It sits between unmanaged devices and the upstream network, captures traffic locally, runs ML scoring without cloud dependency, and hosts the operator dashboard. Phase 2 keeps the original Phase 1 detection algorithms **pinned** and observation-first.

## Network interfaces

| IF | Address | Role |
|----|---------|------|
| **eth0** | `192.168.31.19` | Management / operator access (dashboard `:5001`, SSH) |
| **eth1** | `192.168.10.1` | IoT LAN gateway for physical devices |

Physical capture watches eth1. Docker lab uses an isolated bridge (`172.20.0.0/24`) inside Compose.

## Dual observation modes

### Docker Simulation
Five container endpoints (laptop, camera, thermostat, phone, printer) generate traffic on the lab Docker LAN. The firewall container aggregates windows into **PostgreSQL**, serves the dashboard API, and can run attack simulations safely without touching the home IoT LAN.

### Physical Device Observation
Real devices on `192.168.10.0/24` are identified primarily by **MAC**. Packets are exported over IPC to the host **physical evaluator**, which writes **SQLite** (`physical-phase1.sqlite`) and publishes JSON state/timeline/events for the dashboard.

The two pipelines share UI chrome but **must not mix** device inventories, windows, or notification contexts (`docker_simulation` vs `physical_observation`).

## Pipeline stages

1. **Packet capture** — lab: Docker firewall; physical: host exporter on eth1.
2. **Feature extraction** — Phase 1 feature schema (pinned release).
3. **Window aggregation** — typically 60s COMPLETE windows (watermark + min packets).
4. **ML evaluation** — Isolation Forest + Autoencoder scores; EMA trust.
5. **Hard-rule detection** — e.g. SYN_FLOOD (`syn_count > 100` and few non-SYN TCP).
6. **Trust score & tiers** — TRUSTED / CAUTIOUS / QUARANTINE / LEARNING.
7. **Persistence** — PostgreSQL (Docker) or SQLite (physical).
8. **API + dashboard** — Flask/HTTP adapter; `phase1.html`, Trust Timeline, Network Map, Anomaly Events.
9. **Notifications** — SMTP to MailHog (`trustedge@lab.local` → `operator@lab.local`) with observation-context labels and a durable watermark.

## Gateway as infrastructure

MAC `e8:03:12:06:19:dd` / `192.168.10.1` is **not** an ordinary endpoint learner. Lifecycle `INFRASTRUCTURE`; reason `infrastructure_exempt`. It must not receive endpoint ML learning or appear as a quarantinable endpoint.

## Enforcement (disabled)

Logical tiers can still change. Physical packet blocking requires LIVE/enforcement markers and nftables mutation — **all disabled** in this lab (`enforcement_live=false`, no LIVE marker). A logical QUARANTINE does **not** disconnect the Windows laptop.
