# Physical observation attach (wired) — dual-plane + dashboard bridge

**Status (Stage 3):** host eth1 observations are visible in the existing `/phase1` **Physical Device Observation** mode via a read-only snapshot bridge. Docker Simulation remains on `172.20.0.0/24`.

---

## Decision (concrete)

| Plane | Capture | Subnet | Operator UI | Persistence |
| --- | --- | --- | --- | --- |
| **Docker Simulation** | Lab firewall on `lab_lan` | `172.20.0.0/24` | `/phase1` → Docker Simulation | Lab PostgreSQL + Gateway |
| **Physical observation** | Host `trustedge-runtime` on **eth1** | `192.168.10.0/24` | `/phase1` → Physical Device Observation | Host snapshot JSON (read-only into API) |

**Hard rules**

1. Do **not** enroll `192.168.10.x` into lab Postgres / `POST /p1/devices`. Lab `NftPolicy` is bound to `TRUSTEDGE_SUBNET=172.20.0.0/24`.
2. Do **not** bridge eth1 packets into the lab Scapy sniffer.
3. Do **not** copy host-candidate trust/tier into Phase 1 trust fields — show **OBSERVED** / trust **n/a** until a native Phase 1 cutover.
4. Timeline history for overlay devices is empty (no synthetic points).

---

## Data path (eth1 → dashboard)

```text
Windows laptop 192.168.10.120 (MAC b0:95:75:88:dd:2d)
  → eth1 AF_PACKET capture (trustedge-runtime / runtime.pi_service)
  → /var/lib/trustedge/phase2-dashboard-state.json  (observation: current)
  → bind-mount into lab firewall (:ro)
  → trustedge.physical_bridge.physical_overlay_views()
  → phase1_compat.device_snapshot() merge (no PG write)
  → GET /p1/devices
  → phase1.html Physical Device Observation filter (192.168.10.*)
```

Registry identity (name/IP) comes from `/etc/trustedge/devices.json`.

Enable on Pi with [`docker-compose.physical-bridge.yml`](docker-compose.physical-bridge.yml).

---

## Verified Stage 2/3 facts

| Check | Result |
| --- | --- |
| Host runtime | Capturing `lan_interface=eth1`, subnet `192.168.10.0/24` |
| Snapshot device | MAC `b0:95:75:88:dd:2d`, `observation=current`, fresh `last_window_end` |
| Registry | IP `192.168.10.120`, name Windows test laptop |
| Lab Docker | Five sim devices on `172.20.0.10–14` unchanged |

---

## Remaining (not this stage)

- Phase 1 Gateway trust/learning/enforcement for physical IPs (native cutover).
- Physical quarantine from the dual-mode dashboard.
- Wireless IoT LAN.
