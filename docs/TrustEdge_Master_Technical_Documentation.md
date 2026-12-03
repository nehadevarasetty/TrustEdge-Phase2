---
title: "TRUSTEDGE: COMPLETE TECHNICAL ARCHITECTURE, IMPLEMENTATION, MACHINE LEARNING, HARDWARE AND OPERATIONAL DOCUMENTATION"
author: "TrustEdge repository-inspected documentation"
date: "2026-12-02"
---

# TRUSTEDGE: COMPLETE TECHNICAL ARCHITECTURE, IMPLEMENTATION, MACHINE LEARNING, HARDWARE AND OPERATIONAL DOCUMENTATION

**Master technical textbook, architecture guide, implementation manual, hardware guide, software guide, ML explanation, testing manual, and viva preparation resource.**

| Field | Value |
|-------|-------|
| Repository | trustedge-phase2-integration |
| Build date | 2026-12-02 |
| Physical algorithm pin | artifacts/phase1-release-pin/ |
| Physical enforcement | DISABLED (must remain disabled) |
| Docker lab subnets | 172.20.0.0/24, 172.21.0.0/24, 172.22.0.0/24 |
| Physical IoT LAN | 192.168.10.0/24 (GW 192.168.10.1) |
| Management LAN | 192.168.31.0/24 (Pi 192.168.31.19 DOCUMENTED) |

## Accuracy legend

| Label | Meaning |
|-------|---------|
| VERIFIED | Confirmed from source, units, compose, or read-only evidence |
| DOCUMENTED | Project docs / prior audits |
| OPERATOR-REPORTED | 2026-12-02 physical demonstration evidence |
| INFERRED | Strongly suggested by evidence; exact field not retained |
| UNVERIFIED | Not confirmed in this pass |

## Safety rules

1. Never enable physical LIVE enforcement for academic demos.
2. Never casually run `docker compose down -v`.
3. Never SQL-edit tiers to force outcomes.
4. Never execute attacks from this document automatically.
5. Never mix Docker and physical data planes or thresholds.
6. Never change nftables to work around the :8080 mild-script preflight failure.

## Table of contents

- Part 1 — Introduction and fundamentals
- Part 2 — System architecture
- Part 3 — Hardware architecture
- Part 4 — Networking fundamentals
- Part 5 — Software stack
- Part 6 — Frontend and dashboard
- Part 7 — Backend and API
- Part 8 — Databases
- Part 9 — Device tiers
- Part 10 — Machine learning
- Part 11 — Attack detection
- Part 12 — Docker simulation
- Part 13 — Physical Windows demonstration
- Part 14 — Authentication and recovery
- Part 15 — Deployment and runtime
- Part 16 — Troubleshooting
- Part 17 — Codebase map
- Part 18 — Viva Q&A (100+)
- Part 19 — Limitations and future work
- Part 20 — Glossary and revision sheets
- Part 21 — Mac development and execution guide
- Part 22 — Testing and QA
- Part 23 — Security and data leakage audit
- Part 24 — Failure-mode analysis
- Part 25 — System integration and release readiness
- Part 26 — Testing/security documentation index

---

# PART 1 — PROJECT INTRODUCTION AND FUNDAMENTALS

## 1.1 What is TrustEdge?

TrustEdge is an **edge trust-evaluation system** for IoT and LAN traffic. It watches how devices behave over fixed **observation windows**, converts that behaviour into a numeric **feature vector**, applies **hard rules** and **unsupervised machine-learning anomaly scores**, maintains a continuous **trust score**, and maps that score onto operator-visible tiers: **TRUSTED**, **CAUTIOUS**, and **QUARANTINE**.

It is **not** primarily a classic allow/deny packet firewall product. The lab and physical deployments emphasise *detection, trust history, and operator policy*. Optional **physical nftables enforcement** exists in the architecture but is kept **DISABLED** unless an explicit LIVE activation procedure is separately authorised.

VERIFIED code anchors: `trustedge/detection.py`, `trustedge/trust.py`, `trustedge/features.py`, `physical_phase1/evaluator.py`, `trustedge/static/phase1.html`, `artifacts/phase1-release-pin/`.

## 1.2 What is an IoT network?

An IoT (Internet of Things) network connects constrained or purpose-built devices—cameras, thermostats, printers, phones, sensors—often alongside laptops. Devices usually speak IPv4, talk to gateways and DNS/web services, and have limited security UI compared with a managed laptop fleet.

In TrustEdge’s **Docker simulation**, IoT-like devices live on `172.20.0.0/24`. In the **physical lab**, devices live on `192.168.10.0/24` behind the Pi’s `eth1` gateway `192.168.10.1`.

## 1.3 What is an edge firewall / edge trust gateway?

“Edge” means the decision point sits close to the devices—on a home/lab gateway—rather than only in a distant cloud. A conventional edge firewall filters packets by address/port/state. TrustEdge’s edge role is broader: it **profiles behaviour over time** and assigns **trust tiers**.

## 1.4 Why a conventional firewall can be insufficient

ACL firewalls answer: “Is this 5-tuple allowed?” They struggle when a previously allowed camera starts scanning the LAN, a laptop suddenly emits flood/scan-like traffic, or the operator needs a *history of trust*, not only a binary drop. TrustEdge adds behaviour windows, ML scores, hard rules, and sticky quarantine semantics.

## 1.5 Anomaly detection

Anomaly detection asks whether current behaviour is unusual compared with a learned baseline of “normal.” TrustEdge uses unsupervised methods (Isolation Forest and an autoencoder path) after a device accumulates enough baseline windows (50).

## 1.6 Device profiling

Profiling summarises traffic into a stable feature vector per window (packet rates, port diversity, SYN intensity, protocol mix, timing, entropy). Identity on the physical path is primarily **MAC address**; Docker simulation enrols by **IP**.

## 1.7 Trust-based access control

Trust-based control maps a continuous trust score into tiers. In this project, **logical quarantine** updates desired tier and dashboard/API state. **Physical packet blocking** via nftables quarantine sets is a separate LIVE path and must remain off for the academic demonstration configuration.

## 1.8 Why edge computing helps IoT security

Local observation avoids depending on cloud round-trips for every window, keeps packet metadata on-lab, and allows demonstration without shipping raw traffic off-site. Phase A documentation emphasises local-first operation with cloud telemetry disabled.

## 1.9 Threats this project targets (as implemented)

From pinned `hard_rule_check` and lab scenarios: SYN-heavy floods (`SYN_FLOOD`), extreme packet volume (`VOLUME_ANOMALY`), high destination-port entropy (`PORT_SCAN`), VPN-port bursts (`VPN_TUNNEL_DETECTED`), and soft behavioural anomalies via Isolation Forest / AE scores.

## 1.10 What makes TrustEdge different

1. EWMA trust + streak gates (`trustedge/trust.py` / pinned release).
2. Sticky QUARANTINE requiring operator lift.
3. Dual contexts: Docker Postgres vs physical SQLite.
4. Bounded prepared attack scripts for demos.
5. Dual dashboard observation modes.

### Practical example

A Windows laptop on `192.168.10.79` (MAC `84:2a:fd:92:ae:91`) sends unusual multi-port UDP toward the Pi gateway. eth1 captures frames; the evaluator completes a 60s window; score/hard-rule path may drive trust to 0.1 and tier to QUARANTINE **logically**, while nftables `quarantine_mac` remains empty because LIVE enforcement is off (OPERATOR-REPORTED 2026-12-02).

---

# PART 2 — COMPLETE SYSTEM ARCHITECTURE

## 2.1 Layered architecture

| # | Layer | Physical | Docker |
|---|-------|----------|--------|
| 1 | Hardware | Pi 5, eth0/eth1, Windows, AP | Docker engine |
| 2 | Network | 192.168.10/24 + 192.168.31/24 | 172.20/21/22 |
| 3 | Packet capture | AF_PACKET eth1 | Lab firewall capture |
| 4 | Collection/export | Unix IPC tee | In-container path |
| 5 | Feature extraction | features.extract | features.extract |
| 6 | ML/detection | pinned IF+AE+hard rules | same family in container |
| 7 | Trust/policy | trust.evaluate | trust.evaluate |
| 8 | Persistence | SQLite | PostgreSQL |
| 9 | Backend/API | /p1 + physical views | /p1 + PgStorage |
| 10 | Frontend | phase1.html modes | phase1.html modes |
| 11 | Operator admin | lift inbox, audit | lift, enroll, attacks |
| 12 | Simulation env | — | compose lab |

## 2.2 System architecture diagram

```mermaid
flowchart TB
  subgraph HW[Physical hardware layer]
    WIN[Windows laptop]
    AP[Wi-Fi AP / router]
    PI[Raspberry Pi 5]
  end
  subgraph NET[Network layer]
    ETH0[eth0 management]
    ETH1[eth1 IoT LAN GW]
  end
  subgraph CAP[Capture / export]
    RT[trustedge-runtime]
    SOCK[Unix sockets]
    EV[phase1-evaluator]
  end
  subgraph DET[Detection]
    FEAT[features.extract]
    HR[hard rules]
    ML[IF + AE]
    TR[trust.evaluate]
  end
  subgraph STORE[Persistence]
    SQL[(physical SQLite)]
    ST[state JSON]
    PG[(lab PostgreSQL)]
  end
  subgraph UI[Operator UI]
    API["/p1 API"]
    DASH[phase1.html]
  end
  subgraph DOCK[Docker simulation]
    FW[lab-firewall]
    DEVS[lab devices]
  end
  WIN --> ETH1
  AP --> ETH1
  PI --> ETH0
  PI --> ETH1
  ETH1 --> RT --> SOCK --> EV
  EV --> FEAT --> HR --> ML --> TR
  TR --> SQL
  TR --> ST
  SQL --> API
  ST --> API
  API --> DASH
  DEVS --> FW
  FW --> PG
  FW --> API
```

**How to read every arrow:** physical frames enter eth1; runtime captures and exports; evaluator scores and writes SQLite/state; API serves the dashboard. Docker devices send traffic to the firewall container, which persists into PostgreSQL and also exposes the dashboard API. The two stores must not be mixed.

## 2.3 Physical topology

```mermaid
flowchart LR
  OP[Operator on management LAN] -->|SSH / HTTP :5001| ETH0[Pi eth0]
  WIN[Windows IoT endpoint] --> ETH1[Pi eth1 GW]
  AP[AP on IoT LAN] --> ETH1
```

## 2.4 Docker topology

```mermaid
flowchart TB
  subgraph LAN[172.20.0.0/24]
    L[.10 laptop]
    C[.11 camera]
    T[.12 thermo]
    PH[.13 phone]
    PR[.14 printer]
    FW[firewall .2]
  end
  subgraph WAN[172.21.0.0/24]
    WEB[.10 web]
    SINK[.11 sink]
    DNS[.12 dns]
  end
  subgraph DB[172.22.0.0/24]
    PG[(postgres .20)]
  end
  L & C & T & PH & PR --> FW
  FW --> WEB & SINK & DNS
  FW --> PG
```

## 2.5 Packet-processing sequence

```mermaid
sequenceDiagram
  participant NIC as eth1
  participant RT as runtime
  participant XP as Phase1Exporter
  participant EV as evaluator
  participant DB as SQLite
  participant UI as dashboard
  NIC->>RT: PacketMetadata
  RT->>XP: tee enqueue
  XP->>EV: AF_UNIX packet/control
  EV->>EV: window features rules ML trust
  EV->>DB: persist
  UI->>UI: GET /p1/devices
```

## 2.6 ML inference flow

```mermaid
flowchart LR
  P[Packets] --> F[14 features]
  F --> H{hard_rule_check}
  H -->|SYN/VOLUME/PORT_SCAN| Q[trust 0.1 / QUARANTINE]
  H -->|no hard quarantine rule| IF[IsolationForest]
  IF --> AE[AE suppress path]
  AE --> T[trust.evaluate]
  T --> DB[(DB/state)]
```

## 2.7 Tier transitions

```mermaid
stateDiagram-v2
  [*] --> LEARNING
  LEARNING --> CAUTIOUS: baseline 50 + model ready
  CAUTIOUS --> TRUSTED: 10 clean windows
  TRUSTED --> CAUTIOUS: 3 anomalous windows
  CAUTIOUS --> QUARANTINE: 3 anomalous OR hard rule
  TRUSTED --> QUARANTINE: hard rule
  QUARANTINE --> CAUTIOUS: operator lift only
```

## 2.8 Operator recovery sequence

```mermaid
sequenceDiagram
  participant Op as Operator
  participant API as /p1
  participant Inbox as operator inbox
  participant EV as evaluator
  Op->>API: POST /p1/auth/login
  API-->>Op: data.token
  Op->>API: POST lift-quarantine
  API->>Inbox: command
  EV->>Inbox: drain + apply
  EV-->>API: CAUTIOUS persisted
```

## 2.9 Frontend–backend–database

Docker mode reads PostgreSQL through the firewall service. Physical mode overlays SQLite and state JSON through `physical_phase1_views` / `phase1_compat`. Always select the correct dashboard observation mode.

---

# PART 3 — HARDWARE ARCHITECTURE

## 3.1 Component table

| Component | Spec / ID | Connection | Technical function | Role |
|-----------|-----------|------------|--------------------|------|
| Raspberry Pi | Pi 5 Model B Rev 1.0 4GB (DOCUMENTED) | eth0 + USB eth1 | Edge compute | Runtime, evaluator, lab host |
| USB Ethernet | ASIX AX88772B (DOCUMENTED) | USB | Extra NIC | eth1 IoT LAN |
| eth0 | 192.168.31.19/24 | Management | SSH, :5001 | Operator plane |
| eth1 | 192.168.10.1/24 | IoT LAN | GW + AF_PACKET | Observation |
| Windows laptop | MAC 84:2a:fd:92:ae:91 / 192.168.10.79 | IoT LAN | Test endpoint | Physical demos |
| AP/router | b0:95:75:88:dd:2d / 192.168.10.120 | L2 adjacent | AP/router | Ambient infra |
| Operator Mac | management LAN | Ethernet/Wi-Fi | Browser/SSH | Control |
| Tailscale | 100.85.116.8 (DOCUMENTED) | overlay | Remote SSH | Optional |
| Storage | system disk | local | SQLite + logs | Persistence |
| Power | Pi PSU | USB-C | Power | Availability |

## 3.2 Capture, forward, filter, block, quarantine

1. **Capture** — AF_PACKET copies frames into metadata (does not drop).
2. **Forward** — routing/NAT may forward IoT traffic.
3. **Filter** — host nftables may timeout/refuse ports (including known :8080 behaviour).
4. **Block (LIVE)** — quarantine set drops; **must stay disabled**.
5. **Logical quarantine** — desired_tier=QUARANTINE while packets may still flow if LIVE=0.

## 3.3 AF_PACKET and why eth1 traffic is visible

The runtime binds an AF_PACKET socket to the LAN interface. Any Ethernet frame appearing on eth1 — including SYNs that later timeout — can be parsed into `PacketMetadata` and exported when `TRUSTEDGE_PHASE1_EXPORT=1`. Physical adapter fidelity records `flag_fidelity=syn_only` and `packet_size_semantics=ipv4_total_length`.

## 3.4 Observation-only configuration

Keep `/var/lib/trustedge/physical-enforcement.live` absent and `TRUSTEDGE_PHYSICAL_ENFORCEMENT_LIVE=0`. Confirm quarantine sets empty during demos.

---

# PART 4 — NETWORKING FUNDAMENTALS USED IN TRUSTEDGE

This chapter teaches the networking ideas TrustEdge depends on. For every concept you get: (1) what it means, (2) why it matters, (3) how TrustEdge uses it, (4) a practical example from our setup.

## 4.1 OSI model

**Meaning.** The OSI model is a seven-layer teaching framework (Physical, Data Link, Network, Transport, Session, Presentation, Application).

**Why it matters.** It gives vocabulary for where problems live (cable vs MAC vs IP vs TCP).

**TrustEdge use.** Capture and features live mainly at Data Link (MAC), Network (IPv4), and Transport (TCP/UDP/ICMP ports and SYN).

**Example.** A Windows SYN probe is an Ethernet frame (L2) carrying IPv4 (L3) carrying TCP SYN (L4) observed on eth1.

## 4.2 TCP/IP model

**Meaning.** A four-layer practical model: Link, Internet, Transport, Application.

**Why it matters.** Real stacks and packet captures are closer to TCP/IP than full OSI session/presentation splits.

**TrustEdge use.** Feature extraction ignores application payloads and focuses on transport/network metadata available from capture.

**Example.** Dashboard HTTP on :5001 is application traffic on the management LAN; it is not the eth1 observation plane.

## 4.3 Ethernet frames

**Meaning.** Layer-2 frames with source and destination MAC addresses plus ethertype.

**Why it matters.** On a LAN segment, MAC identity is stable even if DHCP changes IP.

**TrustEdge use.** Physical devices are keyed by normalised source MAC in SQLite `devices.mac`.

**Example.** Laptop frames show source MAC `84:2a:fd:92:ae:91` on eth1.

## 4.4 IPv4 packets

**Meaning.** Network-layer datagrams with source/destination IP and total length.

**Why it matters.** Subnetting, routing, and size features depend on IPv4 fields.

**TrustEdge use.** Physical `packet_size_semantics=ipv4_total_length`; `last_ip` is stored beside MAC.

**Example.** Laptop `192.168.10.79` inside `192.168.10.0/24`.

## 4.5 TCP and UDP

**Meaning.** Transport protocols: TCP is connection-oriented with flags (SYN/ACK/…); UDP is connectionless datagrams.

**Why it matters.** Attacks often abuse handshake volume (TCP) or fan-out ports (UDP).

**TrustEdge use.** `tcp_fraction`, `udp_fraction`, `syn_count`, destination ports, entropy.

**Example.** Dec 2 UDP multi-port probes raised port entropy; TCP probes to 20000–20019 produced SYN counts on eth1.

## 4.6 ICMP

**Meaning.** Control/messaging protocol (echo, unreachable, etc.).

**Why it matters.** Floods can inflate packet counts without TCP/UDP ports.

**TrustEdge use.** `icmp_fraction`; volume hard rule counts all packets.

**Example.** Lab simulations can generate ICMP-heavy windows that trip `VOLUME_ANOMALY` when total>5000.

## 4.7 MAC addresses

**Meaning.** 48-bit link-layer identifiers, usually written hex with colons.

**Why it matters.** Primary physical identity when IPs churn.

**TrustEdge use.** PK in physical DB; infrastructure registry matches gateway MAC.

**Example.** Gateway MAC documented as `e8:03:12:06:19:dd` treated as infrastructure.

## 4.8 IP addresses

**Meaning.** Host identifiers in a subnet.

**Why it matters.** Docker enrolment and human-friendly API paths often use IP.

**TrustEdge use.** Lab enrols by IP (`172.20.0.10`…); physical lift URL may use `192.168.10.79` while storage remains MAC-primary.

**Example.** `POST /p1/devices/192.168.10.79/lift-quarantine`.

## 4.9 Subnets and CIDR

**Meaning.** Prefix length notation such as `/24` meaning 256 addresses.

**Why it matters.** Separates management, IoT, and lab planes.

**TrustEdge use.** Strict plane separation: 192.168.31/24 mgmt, 192.168.10/24 IoT, 172.20/21/22 lab.

**Example.** Enrolling a physical IP into lab Postgres would be a plane-mix mistake.

## 4.10 Default gateways

**Meaning.** Router IP used when destination is off-subnet.

**Why it matters.** Wrong gateway means traffic never hits the Pi observation path.

**TrustEdge use.** Windows IoT default route should be `192.168.10.1`. Lab devices forced toward firewall `172.20.0.2` via `ensure_gateway.sh`.

**Example.** Preflight scripts validate gateway before demos.

## 4.11 ARP

**Meaning.** Maps IPv4 addresses to MAC on a LAN.

**Why it matters.** Confirms the endpoint the Pi actually sees.

**TrustEdge use.** Operators check `ip neigh show dev eth1` for REACHABLE laptop/AP entries.

**Example.** REACHABLE `192.168.10.79` tied to laptop MAC during healthy demos.

## 4.12 DNS

**Meaning.** Name → IP resolution.

**Why it matters.** Devices generate DNS traffic in normal baselines.

**TrustEdge use.** Lab DNS container `172.21.0.12`; physical DNS is environment-specific.

**Example.** Normal lab windows include DNS UDP/53 toward the lab DNS IP.

## 4.13 NAT

**Meaning.** Rewriting addresses/ports at a boundary.

**Why it matters.** Can change how return paths look, but observation still keys on observed headers on eth1.

**TrustEdge use.** May exist for Internet access from IoT LAN; scoring does not require understanding every NAT rule.

**Example.** Capture still sees LAN-side headers for devices talking through the Pi.

## 4.14 Routing

**Meaning.** Choosing next hop for a packet.

**Why it matters.** Separates “packet arrived on eth1” from “session succeeded”.

**TrustEdge use.** Observation works even when filtered destinations cause client timeouts.

**Example.** SYNs to filtered high ports still increment `syn_count`.

## 4.15 Ports and sockets

**Meaning.** Transport endpoints; sockets are OS objects binding addresses/ports (or AF_UNIX paths).

**Why it matters.** Port diversity drives scan features; Unix sockets carry IPC.

**TrustEdge use.** Features 4 and 13; exporter/evaluator AF_UNIX under `/run/trustedge/`.

**Example.** Twenty UDP destination ports in one window inflate `unique_dports` and entropy.

## 4.16 TCP handshake and SYN packets

**Meaning.** Handshake starts with SYN; TrustEdge’s physical path treats `tcp_syn` as SYN-without-ACK.

**Why it matters.** SYN floods create many half-open attempts.

**TrustEdge use.** Hard rule `SYN_FLOOD` when syn>100 with almost no non-SYN TCP.

**Example.** Strong prepared script aims to generate refused SYNs toward closed port 9.

## 4.17 Connection timeouts

**Meaning.** Client gives up waiting for SYN-ACK/RST.

**Why it matters.** Filtered ports may yield timeout instead of ConnectionRefused.

**TrustEdge use.** Explains mild/strong preflight failures without implying capture is broken.

**Example.** Ports 20000–20019 timed out on Dec 2 while tcpdump still saw SYNs.

## 4.18 Packet filtering and nftables

**Meaning.** Kernel packet classification/drop/accept rules.

**Why it matters.** Host policy can block demo targets independently of trust tiers.

**TrustEdge use.** Lab firewall uses nftables; physical LIVE quarantine sets exist but must stay empty/disabled.

**Example.** Do not open :8080 via nft just to make `mild_if_http_burst.ps1` pass.

## 4.19 Linux network interfaces

**Meaning.** Named NICs (`eth0`, `eth1`) with addresses and operstate.

**Why it matters.** Capture binds a specific interface.

**TrustEdge use.** Runtime `lan_interface` should be eth1 for physical IoT observation.

**Example.** `ip -br addr` shows eth0 management and eth1 IoT addresses.

## 4.20 Packet capture and AF_PACKET

**Meaning.** AF_PACKET delivers frames to userspace.

**Why it matters.** Enables feature extraction without inline proxying.

**TrustEdge use.** Runtime capture → metadata → Phase1 export tee.

**Example.** Evidence notes under `evidence/stage5.2/CAPTURE_FLOW.txt`.

## 4.21 Unix domain sockets

**Meaning.** IPC endpoints on the filesystem namespace.

**Why it matters.** Decouples capture privileges/process from evaluator process.

**TrustEdge use.** Packet + control channels between exporter and `PhysicalEvaluator`.

**Example.** Boot-time AF_UNIX timeout bursts can latch sticky degraded health until recovery restart.

# PART 5 — SOFTWARE STACK AND TECHNOLOGIES

Only technologies present in the repository are listed.

| Technology | What | Why selected (repo reality) | Where |
|------------|------|-----------------------------|-------|
| Python 3.10–3.13 | Language | Core implementation | trustedge/, physical_phase1/, host_capture/ |
| numpy | Arrays | Feature/ML math | features, detection |
| scikit-learn 1.6.1 | IF + MLP AE | Phase 1 ML pin | detection.py |
| joblib | ML ecosystem | sklearn stack | transitive |
| Scapy | Packets | Lab/live metadata | capture paths |
| SQLAlchemy + Alembic + psycopg | ORM/migrations/driver | Lab Postgres | trustedge/db, alembic/ |
| sqlite3 | DB API | Physical store | physical_phase1/storage.py |
| argon2-cffi | Hashing | Admin passwords | admin auth |
| Chart.js vendored | Charts | Offline UI | static/ |
| Docker Compose | Orchestration | Lab | lab/ |
| PostgreSQL 16 | RDBMS | Sim DB | compose postgres |
| MailHog optional | SMTP sink | Notification demos | compose overlay |
| systemd | Services | Pi runtime | evaluator/runtime units |
| pytest | Tests | QA | tests/ |
| PowerShell | Windows demos | Prepared scripts | prepared_physical_attacks/ |

Frontend is **not** React/Vue — it is static HTML/JS.

---

# PART 6 — FRONTEND AND DASHBOARD

## 6.1 Framework and application structure

The Phase 1 operator experience is intentionally simple and offline-capable: a static page `trustedge/static/phase1.html` served at `/phase1`, styled with local CSS, scripted with local JavaScript, and charted with **vendored Chart.js** (no CDN). There is no React/Vue/Angular app in this repository for Phase 1. A separate Phase 2 console can be launched with `python -m trustedge.dashboard` or `Dashboard.command` for simulation-oriented workflows.

The page structure typically includes a sidebar for navigation, a main content region for cards/tables/charts, and mode controls that switch **Docker Simulation** versus **Physical Device Observation**. Screenshots, when present, are stored as `docs/assets/dashboard-mode-docker.png` and `docs/assets/dashboard-mode-physical.png`.

## 6.2 Main dashboard and device surfaces

**Overview.** Summarises readiness and counts so an operator can see whether the lab firewall or physical path is healthy before a viva demo.

**Device cards / inventory.** Each enrolled or observed device appears with identity (IP and/or MAC), trust value, desired tier, and readiness hints (learning, model_ready). Tier colour conventions: trusted green, cautious amber, quarantine red.

**Device details.** Drill-down shows trust history, recent scores, streaks, last window reason, and classification fields (device_type, lifecycle). Physical rows also expose fidelity fields indirectly via backend payloads (`flag_fidelity`, size semantics).

**Classifications and tiers.** UI labels mirror backend enums TRUSTED / CAUTIOUS / QUARANTINE and learning states. Infrastructure devices should not be presented as ordinary endpoint learners.

**Trust and anomaly visualisations.** Chart.js line/bar views and `trust_timeline.js` help explain EWMA movement across windows — critical for viva storytelling after a quarantine event.

**Event logs.** Anomaly and tier-change feeds come from `/p1/events/*` so operators can narrate “what fired” without SQL.

**Docker vs physical mode.** This is not cosmetic. Wrong mode shows the wrong database plane and can make a successful physical quarantine look “missing.”

## 6.3 API calls, state, errors, auth

After login, the UI stores the bearer token from **`data.token`** and attaches `Authorization: Bearer …` to authenticated calls. `GET /p1/auth/session` acts as a heartbeat. `GET /p1/status` remains public for coarse readiness. On 401, the UI must re-authenticate rather than silently reuse stale tokens. Network errors should be shown without inventing device state.

## 6.4 Journey of clicking a device (end-to-end)

1. **Frontend component:** device card click handler in `phase1.html` JS.
2. **API endpoint:** `GET /p1/devices/<id>` (and often history endpoints).
3. **Backend function:** `phase1_compat.handle` authenticates, authorises role, loads lab storage and/or physical overlay match.
4. **Database/query:** Postgres device row and/or SQLite `devices` + recent `windows`/`trust_history` via physical views.
5. **Response:** JSON document with trust, desired_tier, scores, readiness.
6. **UI update:** detail panel and charts re-render.

Operators lifting quarantine follow the same auth path then `POST .../lift-quarantine`, after which a refresh of devices should show CAUTIOUS with a manual lift reason once the evaluator drains the inbox.

# PART 7 — BACKEND AND API ARCHITECTURE

## 7.1 Entry points

- `trustedge/__main__.py` — gateway entry
- `trustedge/api.py` — HTTP server
- `trustedge/phase1_compat.py` — `/p1` router (`handle`)
- `trustedge/service.py` — lab device processing
- `physical_phase1/__main__.py` — evaluator
- On-Pi `runtime.pi_service` — AF_PACKET + export (host install tree)

## 7.2 API reference (important routes)

| Method | URL | Auth | Purpose |
|--------|-----|------|---------|
| POST | /p1/auth/login | no | Login; token at data.token |
| POST | /p1/auth/refresh | yes | Refresh |
| POST | /p1/auth/logout | yes | Logout |
| GET | /p1/auth/session | yes | Heartbeat |
| GET | /p1/status | public | Readiness |
| GET | /p1/device-types | yes | Types |
| GET | /p1/attack-types | yes | Attack helper catalogue |
| GET | /p1/learning-status | yes | Learning |
| GET | /p1/devices | yes | List |
| POST | /p1/devices | yes | Enrol lab IP |
| GET | /p1/devices/<id> | yes | Detail |
| GET | /p1/devices/<id>/history | yes | History |
| POST | /p1/devices/<id>/lift-quarantine | yes | Operator lift |
| POST | /p1/devices/<id>/rebaseline | yes | Relearn (lab) |
| POST | /p1/devices/<id>/attack | yes | Lab attack helper |
| POST | /p1/devices/lift-all-quarantine | yes | Bulk lift |
| GET | /p1/events/anomalies | yes | Anomalies |
| GET | /p1/events/tier-changes | yes | Tier changes |
| GET | /p1/traffic | yes | Traffic |
| GET | /p1/network-load | yes | Load |
| GET | /p1/topology | yes | Topology |
| GET | /p1/audit-log | yes | Audit |
| GET | /p1/enforcement | yes | Enforcement view |
| GET | /p1/diagnostics | yes | Diagnostics |
| GET | /p1/cloud/* | yes | Local-first/cloud stubs |
| GET/POST | /p1/users | admin | Users |
| GET | /p1/admin/overview | admin | Overview |
| GET | /p1/admin/profile | admin | Profile |
| POST | /p1/admin/password | admin | Password |
| POST | /p1/admin/sessions/revoke-all | admin | Revoke sessions |
| GET | /p1/admin/audit | admin | Admin audit |
| GET | /p1/admin/trust-history | admin | Trust history |

Implementation file for routing: `trustedge/phase1_compat.py`.

### Example shapes (secrets redacted)

Login response includes nested token:

```json
{"status":"ok","data":{"token":"<redacted>","role":"admin"}}
```

Lift:

```http
POST /p1/devices/192.168.10.79/lift-quarantine
Authorization: Bearer <redacted>
Content-Type: application/json

{"reason":"Phase 1 dashboard lift-quarantine"}
```

---

# PART 8 — DATABASE ARCHITECTURE

## 8.A Docker — PostgreSQL

Container `trustedge-lab-postgres` (postgres:16-bookworm) on internal `172.22.0.0/24`. SQLAlchemy + Alembic. Stores enrolled simulation devices and related Phase 2 tables for the lab firewall service.

## 8.B Physical — SQLite

Path `/var/lib/trustedge/physical-phase1.sqlite`. WAL mode. Schema in `physical_phase1/storage.py` (`SCHEMA_VERSION = 2`).

Tables: `meta`, `devices` (mac PK), `baseline_vectors`, `models`, `windows`, `trust_history` (+ index on mac,ts).

### Safe inspection

```bash
python3 - <<'PY'
import sqlite3
con=sqlite3.connect('file:/var/lib/trustedge/physical-phase1.sqlite?mode=ro', uri=True)
print(con.execute('SELECT mac,last_ip,desired_tier,trust FROM devices').fetchall())
PY
```

### Safe backup

SQLite online backup API only. Example demo backup name: `physical-phase1.sqlite.bak.demo-20261202-152246`.

Never UPDATE tiers to force transitions.

---

# PART 9 — DEVICE CLASSIFICATION AND TRUST TIERS

| Constant | Value |
|----------|-------|
| QUARANTINE band | trust < 0.4 |
| CAUTIOUS band | 0.4 ≤ trust < 0.75 |
| TRUSTED band | trust ≥ 0.75 |
| DOWNGRADE_WINDOWS | 3 |
| UPGRADE_WINDOWS | 10 |
| HARD_RULE_TRUST | 0.1 |
| Anomaly threshold | 0.70 |
| Noise floor | 0.50 |
| Baseline windows | 50 |
| Physical window | 60s |
| Min packets | 5 |

Learning devices cannot remain TRUSTED. Soft anomalies step one tier per 3-window streak. Hard rules set trust 0.1 and jump to QUARANTINE. QUARANTINE is sticky until authenticated lift → CAUTIOUS. Infrastructure MACs skip endpoint learning.

Logical quarantine ≠ physical enforcement.

---

# PART 10 — MACHINE LEARNING ARCHITECTURE

## Fundamentals

ML learns patterns from data. TrustEdge Phase 1 detection is **unsupervised anomaly detection**: fit on baseline “normal” windows, score later windows. Training vs inference, features vs vectors, baselines, thresholds, and model persistence (SQLite `models` blob) all apply.

## Isolation Forest

Random partitioning isolates points; anomalies need fewer splits. Implementation: `IsolationForest(n_estimators=100, contamination=..., random_state=42)` after `StandardScaler`, with densified baselines.

## Autoencoder

`MLPRegressor` (6,3,6), tanh, Adam; reconstruction error threshold `max(mean+2.5*std, 0.02)`; can suppress IF scores above 0.50 when error is in-threshold (`docs/PHASE1_ML.md`).

## Fourteen features

| # | Name | Meaning |
|---|------|---------|
| 0 | total_packets | count |
| 1 | total_bytes | sum sizes |
| 2 | duration | last−first timestamp |
| 3 | mean_iat | mean inter-arrival |
| 4 | unique_dports | distinct destination ports |
| 5 | unique_destinations | distinct dst IPs |
| 6 | syn_count | SYN indicators |
| 7 | mean_size | mean size |
| 8 | std_size | size stddev |
| 9 | tcp_fraction | TCP share |
| 10 | udp_fraction | UDP share |
| 11 | icmp_fraction | ICMP share |
| 12 | std_iat | IAT stddev |
| 13 | destination_port_entropy | Shannon entropy of ports |

Code: `artifacts/phase1-release-pin/trustedge/features.py` function `extract`.



### Per-feature deep dive (physical Phase 1)

**total_packets.** Count of packets in the window. Useful as a raw activity meter. Floods and scans usually increase it; quiet devices stay low. Hard rule VOLUME_ANOMALY fires above 5000.

**total_bytes.** Sum of packet sizes (physical: IPv4 total length semantics). Detects heavy transfer even when packet counts are moderate. Exfiltration-like or camera bursts raise this.

**duration.** Time between first and last packet timestamps in the window. Burst attacks can compress effective activity into short spans relative to volume.

**mean_iat.** Mean inter-arrival time between sorted timestamps. Floods shrink IAT; sparse keepalives enlarge it.

**unique_dports.** Number of distinct destination ports. Port scans and multi-port probes raise this quickly.

**unique_destinations.** Distinct destination IPs. Horizontal sweeps raise fan-out beyond a device’s normal peers.

**syn_count.** Count of SYN indicators (`syn` bit or `'S' in tcp_flags`). SYN floods raise this; physical fidelity is syn_only so full flag strings may be absent.

**mean_size / std_size.** Average and population stddev of sizes. Homogeneous floods may show low variance; mixed traffic higher variance.

**tcp_fraction / udp_fraction / icmp_fraction.** Protocol mix shares summing conceptually toward 1 for classified packets. Protocol shifts are strong behavioural signals.

**std_iat.** Variability of inter-arrival times. Irregular attack tooling or bursty cams affect jitter.

**destination_port_entropy.** Shannon entropy of the destination-port histogram with `1e-9` smoothing. Diverse ports → high entropy; hard rule PORT_SCAN if > 3.5. Twenty roughly equal ports approach ~4.3 bits.


Physical vs Docker differ in window length, identity, DB, and capture fidelity — do not mix.

---

# PART 11 — ATTACK DETECTION AND SECURITY LOGIC

Pinned hard rules:

| Rule | Condition | Response |
|------|-----------|----------|
| SYN_FLOOD | syn>100 and approx non-SYN TCP <10 | trust 0.1 → QUARANTINE |
| VOLUME_ANOMALY | total>5000 | trust 0.1 → QUARANTINE |
| PORT_SCAN | entropy>3.5 | trust 0.1 → QUARANTINE |
| VPN_TUNNEL_DETECTED | ≥10 packets on VPN port set | returned string (interpret with evaluator context) |

Soft ML: score≥0.70 contributes to 3-window one-tier downgrades.

**Dec 2 demo:** OPERATOR-REPORTED quarantine at trust 0.1 after UDP multi-port window (1236 pkts, score 1.0). **INFERRED** rule name PORT_SCAN from entropy; not named-proof in retained rows.

Verify via dashboard events, `windows`/`trust_history` SQL read-only, and journals — without enabling LIVE.

---

# PART 12 — DOCKER SIMULATION AND ATTACK TESTING

## Containers (from lab/docker-compose.yml)

| Service | Role |
|---------|------|
| firewall | Gateway, API :8080/:5001, capture |
| postgres | Sim DB |
| laptop / iot-camera / iot-thermostat / phone / printer | LAN devices .10–.14 |
| webserver / wan-sink / dns | WAN services |
| MailHog (overlay) | SMTP UI :8025 |

## Safe operator commands (verified from lab docs/scripts)

```bash
cd lab
bash scripts/prepare_mac_demo.sh
bash scripts/lab_status.sh
bash scripts/enroll_lab_devices.sh
bash scripts/comm_smoke_test.sh
docker compose down          # keeps volumes
# NEVER casually: docker compose down -v
```

Dashboard: `http://127.0.0.1:8080/` and `http://127.0.0.1:5001/phase1` (Docker mode).

Keep all attack testing inside the isolated lab. Use only repository scripts; do not invent commands.

---

# PART 13 — PHYSICAL WINDOWS LAPTOP DEMONSTRATION

## Prepared scripts

| Script | Intent | Known blocker |
|--------|--------|---------------|
| mild_if_http_burst.ps1 | Soft ML via HTTP :8080 | :8080 filtered — do not change nft |
| strong_syn_probe.ps1 | SYN flood via refused :9 | aborts if filtered≠refused |
| windows_preflight_validate.ps1 | Adapter/MAC/route checks | HTTP_8080 expected fail |
| pi_preflight_and_monitor.sh | Read-only Pi evidence | needs evaluator running |

Scripts are UTF-8 BOM + ASCII-oriented for Windows PowerShell 5.1.

## Official 2026-12-02 demonstration (OPERATOR-REPORTED)

1. TCP probes ports 20000–20019 → 20 SYN packets on eth1; connections timed out (filtered).
2. UDP test across 20 ports → COMPLETE window with **1,236 packets**, anomaly score **1.0**, **TRUSTED → QUARANTINE**, trust **0.1**.
3. Safety: evaluator active; quarantine_mac empty; LIVE marker absent.
4. DB backup created: `physical-phase1.sqlite.bak.demo-20261202-152246`.
5. Official authenticated lift `POST /p1/devices/192.168.10.79/lift-quarantine` using `data.token` → **QUARANTINE → CAUTIOUS**, reason `manual_lift`, then trust rebuilding toward TRUSTED with clean windows.

Proven results above are operator-reported. Detection rule name for the UDP window is **inferred** (PORT_SCAN likely), not named-proof.

Physical enforcement remained disabled and must remain disabled. Do not execute attacks while reading this document.

---

# PART 14 — AUTHENTICATION AND OPERATOR RECOVERY

- Login: `POST /p1/auth/login`
- Bearer JWT on subsequent calls
- Refresh/logout/session endpoints under `/p1/auth/*`
- Roles: admin / operator / viewer
- Lift: `POST /p1/devices/<id>/lift-quarantine` → physical operator inbox → evaluator apply → CAUTIOUS
- Audit via `/p1/audit-log` and admin audit routes
- **Token nesting:** `data.token`
- **Forbidden:** direct SQL tier edits; sharing real passwords/tokens in docs

---

# PART 15 — DEPLOYMENT AND RUNTIME MANAGEMENT

## systemd (Pi)

| Unit | Role |
|------|------|
| trustedge-phase1-evaluator.service | physical scoring IPC server |
| trustedge-runtime.service | AF_PACKET + Phase1 export |
| trustedge-lab.service | compose lab |
| trustedge.service | dashboard/API related host service |

Evaluator should start before runtime sockets are required. Env: `/etc/trustedge/phase1-export.env` with export enabled when used.

### Health commands

```bash
systemctl is-active trustedge-phase1-evaluator trustedge-runtime
journalctl -u trustedge-runtime -n 50 --no-pager
ip -br addr
ip neigh show dev eth1
```

Ordered recovery (only with explicit approval): stop runtime → stop evaluator → start evaluator → wait sockets → start runtime.

Backups: SQLite online backup. Never wipe volumes casually.

---

# PART 16 — TROUBLESHOOTING GUIDE

| Problem | Symptoms | Likely cause | Diagnose | Safe fix | Never |
|---------|----------|--------------|----------|----------|-------|
| Dashboard not loading | browser error | firewall/API down | curl :5001/phase1; docker ps | restart lab service (approved) | down -v |
| Auth errors | 401 | bad/expired token; wrong nesting | re-login; check data.token | new login | commit tokens |
| Missing Authorization | 401 | header omitted | inspect request | add Bearer | |
| Evaluator inactive | no COMPLETE | unit dead | systemctl/journal | approved restart order | LIVE=1 |
| Runtime inactive | no packets | unit/export off | journal; env file | approved restart | |
| IPC disconnects | incomplete windows | socket burst/timeout | windows.reason; journals | approved two-service restart | wipe DB |
| Incomplete windows | state INCOMPLETE | loss/watermark/min packets | SQL read-only | wait/fix export | force tiers |
| No Windows traffic | empty capture | wrong NIC/route/GW | Get-NetRoute; tcpdump eth1 | fix Windows route | open nft casually |
| Wrong interface | packets elsewhere | capture not eth1 | ip link; unit config | correct lan_interface | |
| Bad IP/MAC attribution | wrong device card | DHCP/MAC change | neigh; devices table | update understanding | SQL spoof |
| Docker net problems | devices unreachable | compose/gateway | lab_status; ensure_gateway | recreate containers keeping volumes | down -v |
| :8080 timeout | mild preflight fail | filtered port | expected | use other approved path | change nft |
| PS parse errors | script fails parse | BOM/encoding | use prepared scripts | replace with BOM copy | |
| UTF-8 BOM issues | weird first token | missing BOM | rewrite BOM | prepared file | |
| DB errors | API/storage fail | lock/corrupt | journal; integrity check | restore backup | hand-edit tiers |
| Stuck QUARANTINE | forever Q | sticky policy | check desired_tier | official lift | SQL UPDATE |
| Stuck CAUTIOUS | not TRUSTED | needs 10 clean | watch windows | wait/observe | force TRUSTED |
| Trust fluctuations | bouncing score | ambient traffic/ML | history charts | explain noise floor | disable detection |
| UI/backend mismatch | wrong mode | Docker vs physical filter | toggle mode | select correct mode | mix DBs |
| ML not ready | learning | <50 baselines | baseline_count | wait traffic | copy alien models |

---

# PART 17 — CODEBASE EXPLORATION GUIDE

## Repository map

| Path | Responsibility |
|------|----------------|
| trustedge/ | Core package: API, detection, trust, storage, dashboard, physical views |
| physical_phase1/ | Physical evaluator process |
| host_capture/ | Export tee/IPC helpers |
| lab/ | Compose, scripts, prepared physical attacks |
| artifacts/phase1-release-pin/ | Frozen physical algorithms |
| tests/ | pytest |
| docs/ | Documentation |
| alembic/ | Postgres migrations |
| deployment/, deploy/ | Pi deploy notes |
| evidence/ | Capture-flow evidence |

## Important files

| File | Responsibility | Key symbols |
|------|----------------|-------------|
| trustedge/features.py | 14-feature extract | extract, FEATURE_NAMES |
| trustedge/detection.py | hard rules, IF, AE | hard_rule_check, Phase1Detector |
| trustedge/trust.py | EWMA + tiers | evaluate, next_trust, target_tier |
| trustedge/phase1_compat.py | /p1 routes | handle |
| trustedge/api.py | HTTP entry | server routes |
| physical_phase1/evaluator.py | physical scoring | PhysicalEvaluator, handle_packet |
| physical_phase1/windows.py | 60s windows | WINDOW_SECONDS, MIN_PACKETS |
| physical_phase1/storage.py | SQLite | PhysicalStorage |
| physical_phase1/adapter.py | metadata fidelity | syn_only |
| host_capture/exporter.py | IPC export | Phase1Exporter |
| host_capture/tee.py | non-blocking tee | |
| lab/docker-compose.yml | lab topology | services/networks |

## Critical path (physical)

1. Packet received (AF_PACKET)
2. Packet exported (Phase1Exporter)
3. Grouped into window (DeviceWindows)
4. Features extracted (features.extract)
5. Anomaly score / hard rule (detection)
6. Trust updated (trust.evaluate)
7. Tier changed (desired_tier)
8. Database updated (PhysicalStorage)
9. State published (_publish)
10. API returns device (/p1/devices)
11. Dashboard renders (phase1.html)

---

# PART 18 — PROJECT VIVA AND TECHNICAL INTERVIEW PREPARATION

This chapter contains **120** examined Q&A items grounded in the repository. Practise answering aloud with diagrams from Part 2.

### Q1. What is TrustEdge?

**Answer.** An edge trust-evaluation system for IoT/LAN traffic that scores observation windows, updates an EWMA trust score, and assigns TRUSTED/CAUTIOUS/QUARANTINE tiers. Primary modules include trustedge/detection.py, trust.py, features.py, and physical_phase1/evaluator.py.

### Q2. What problem does TrustEdge solve?

**Answer.** Conventional ACL firewalls miss behavioural change. TrustEdge builds a trust history from features, hard rules, and unsupervised ML so operators can see when a device stops behaving like itself.

### Q3. Is TrustEdge primarily an allow/deny firewall?

**Answer.** No. The demonstrated product surface is detection and trust policy. Optional physical nftables enforcement exists but is DISABLED for the academic configuration.

### Q4. What are the three trust tiers?

**Answer.** TRUSTED (trust ≥ 0.75), CAUTIOUS (0.4 ≤ trust < 0.75), QUARANTINE (trust < 0.4), from pinned target_tier().

### Q5. What is an observation window?

**Answer.** A fixed time bucket of packets for one device. Physical default is 60 seconds (physical_phase1/windows.py). Lab often uses 5 seconds via TRUSTEDGE_WINDOW_SECONDS.

### Q6. What is FEATURE_SCHEMA?

**Answer.** phase1-14-v1 — the ordered 14-feature contract in features.py.

### Q7. Docker vs physical in one sentence?

**Answer.** Docker proves algorithms on 172.20/172.21 with PostgreSQL; physical proves real eth1 capture on 192.168.10.0/24 with SQLite.

### Q8. Why sticky quarantine?

**Answer.** Intentional security correction: QUARANTINE must not self-heal from good windows; only an authenticated operator lift returns the device to CAUTIOUS.

### Q9. Where is the physical algorithm pin?

**Answer.** artifacts/phase1-release-pin/ — source of truth for physical Phase 1 algorithms.

### Q10. What must never be enabled in demos?

**Answer.** Physical LIVE enforcement (marker physical-enforcement.live and TRUSTEDGE_PHYSICAL_ENFORCEMENT_LIVE=1).

### Q11. Why Raspberry Pi?

**Answer.** Low-cost edge host that can separate management (eth0) and IoT LAN (USB eth1), run capture + evaluator + lab containers locally.

### Q12. What is eth0 used for?

**Answer.** Management LAN (documented 192.168.31.19) for SSH and dashboard access on :5001.

### Q13. What is eth1 used for?

**Answer.** IoT LAN gateway 192.168.10.1 and AF_PACKET observation for physical Phase 1.

### Q14. Which USB Ethernet chip is documented?

**Answer.** ASIX AX88772B providing eth1 (documented in prior hardware audits).

### Q15. How is the Windows laptop identified?

**Answer.** Primarily by MAC 84:2a:fd:92:ae:91 with last IP 192.168.10.79 (operator-reported/documented demo identity).

### Q16. What is Tailscale’s role?

**Answer.** Optional overlay remote access (Pi address documented as 100.85.116.8). Not required for LAN demos.

### Q17. Does capture require TCP handshake completion?

**Answer.** No. SYN packets that later timeout still appear on eth1 and count in features.

### Q18. Capture vs forward?

**Answer.** Capture copies metadata to userspace; forward is kernel routing/NAT — independent concerns.

### Q19. Logical vs physical quarantine?

**Answer.** Logical updates desired_tier in SQLite/API; physical would program nftables drops only when LIVE is enabled.

### Q20. What is AF_PACKET?

**Answer.** Linux socket family that delivers L2 frames from an interface to userspace for observation.

### Q21. Which OSI layers matter most?

**Answer.** Layers 2–4: Ethernet MAC identity, IPv4 addressing/length, TCP/UDP/ICMP features.

### Q22. What is ARP used for here?

**Answer.** Resolving IP to MAC on eth1; ip neigh shows REACHABLE demo endpoints.

### Q23. What is destination_port_entropy?

**Answer.** Shannon entropy of the destination-port histogram in a window; hard rule fires if > 3.5.

### Q24. Why can :8080 fail from Windows?

**Answer.** Host filtering may timeout connections to :8080 on the Pi path. Do not change nftables to force the mild script.

### Q25. ConnectionRefused vs timeout for strong script?

**Answer.** strong_syn_probe.ps1 preflight expects refused on closed port :9; a filter/timeout can abort the script.

### Q26. What is CIDR for the IoT LAN?

**Answer.** 192.168.10.0/24 with gateway 192.168.10.1.

### Q27. Lab LAN/WAN CIDRs?

**Answer.** LAN 172.20.0.0/24, WAN 172.21.0.0/24, DB 172.22.0.0/24 internal.

### Q28. Firewall container IP?

**Answer.** 172.20.0.2 on LAN and 172.21.0.2 on WAN (compose).

### Q29. What is a Unix domain socket doing?

**Answer.** Carrying Phase 1 export IPC between runtime exporter and physical evaluator under /run/trustedge/.

### Q30. Does NAT affect scoring?

**Answer.** Scoring uses observed packets on the capture path; NAT may exist for Internet access but is not the trust engine.

### Q31. What framework is the Phase 1 UI?

**Answer.** Vanilla HTML/CSS/JS in trustedge/static/phase1.html — not React/Vue.

### Q32. Where are charts from?

**Answer.** Vendored Chart.js (no CDN), plus trust_timeline.js.

### Q33. What are the two dashboard modes?

**Answer.** Docker Simulation and Physical Device Observation.

### Q34. How does login token nesting work?

**Answer.** Token is under data.token in the login JSON — top-level token reads fail.

### Q35. Path for the Phase 1 UI?

**Answer.** /phase1 serving phase1.html.

### Q36. How do tier colours typically appear?

**Answer.** Trusted green, cautious amber, quarantine red (UI convention).

### Q37. Which endpoint lists devices?

**Answer.** GET /p1/devices with Bearer auth.

### Q38. Which endpoint shows anomalies?

**Answer.** GET /p1/events/anomalies.

### Q39. Which endpoint shows tier changes?

**Answer.** GET /p1/events/tier-changes.

### Q40. Can the browser capture packets?

**Answer.** No. It only consumes API/state produced by backend/evaluator.

### Q41. Where is /p1 routed?

**Answer.** trustedge/api.py delegates to phase1_compat.handle.

### Q42. Is GET /p1/status authenticated?

**Answer.** It is public; most other /p1 routes require auth.

### Q43. How does physical lift work?

**Answer.** POST /p1/devices/<ip>/lift-quarantine writes an operator command; evaluator drains inbox and sets CAUTIOUS.

### Q44. Can you enrol physical 192.168.10 via POST /p1/devices?

**Answer.** Physical overlay restricts enroll/attack/rebaseline; lift-quarantine is allowed.

### Q45. What roles exist?

**Answer.** admin, operator, viewer (enforced in phase1_compat).

### Q46. What hashes passwords?

**Answer.** argon2-cffi (admin auth path).

### Q47. What is phase1_compat’s job?

**Answer.** Compatibility API: auth, devices, events, admin, and physical overlay merge.

### Q48. What publishes physical state for the UI?

**Answer.** PhysicalEvaluator._publish writes state JSON consumed by physical views.

### Q49. What is the operator inbox?

**Answer.** Filesystem command drop used so the API can request lifts without sharing the evaluator’s DB lock incorrectly.

### Q50. Where is JWT/session logic?

**Answer.** trustedge/phase1_auth.py used by compat login/refresh/logout/session.

### Q51. Why SQLite for physical?

**Answer.** Local single-writer store beside the evaluator, isolated from lab Postgres, WAL for durability.

### Q52. Why PostgreSQL for Docker?

**Answer.** Multi-service lab concurrency and the Phase 2 SQLAlchemy storage path.

### Q53. Physical DB path?

**Answer.** /var/lib/trustedge/physical-phase1.sqlite

### Q54. Physical devices primary key?

**Answer.** mac TEXT PRIMARY KEY.

### Q55. Name five physical tables?

**Answer.** meta, devices, baseline_vectors, models, windows, trust_history.

### Q56. What does models store?

**Answer.** Pickled ML bundle blob, sklearn_version, release_pin_json, updated_at.

### Q57. How to inspect safely?

**Answer.** Open with sqlite URI mode=ro; never write tiers by hand.

### Q58. How to back up safely?

**Answer.** SQLite online backup API — not cp of a live WAL DB.

### Q59. SCHEMA_VERSION?

**Answer.** 2 in physical_phase1/storage.py.

### Q60. What is flag_fidelity?

**Answer.** syn_only for physical — export exposes SYN-without-ACK, not full classic flag strings.

### Q61. Supervised vs unsupervised here?

**Answer.** TrustEdge Phase 1 scoring is unsupervised anomaly detection on baselines — no labelled attack set required to fit IF/AE.

### Q62. How many baseline windows?

**Answer.** 50 (BASELINE_WINDOWS / BASELINE_REQUIRED).

### Q63. Isolation Forest parameters?

**Answer.** n_estimators=100, random_state=42, device-type contamination map.

### Q64. What is densify_baseline_vectors?

**Answer.** Expands known-normal vectors with convex mixes and bounded volume variants so high-load normal is not frozen as the contamination outlier.

### Q65. AE architecture?

**Answer.** MLPRegressor hidden (6,3,6), tanh, Adam, max_iter 1000, tol 1e-5, adaptive LR starting 0.01, seed 42.

### Q66. What is reconstruction error?

**Answer.** Difference between input feature vector and AE output; used with threshold max(mean+2.5*std, 0.02).

### Q67. How does AE suppress scores?

**Answer.** When reconstruction error is within threshold, scores above 0.50 can be suppressed; otherwise IF score remains.

### Q68. Anomaly threshold?

**Answer.** 0.70 for streak downgrades; noise floor 0.50 for clean/EWMA paths.

### Q69. Why entropy detects scans?

**Answer.** Many distinct destination ports flatten the port histogram, raising Shannon entropy.

### Q70. Feature index of entropy?

**Answer.** Feature 13 — destination_port_entropy.

### Q71. SYN_FLOOD rule?

**Answer.** syn > 100 and approx non-SYN TCP < 10 → 'SYN_FLOOD'.

### Q72. VOLUME_ANOMALY rule?

**Answer.** total_packets > 5000 → 'VOLUME_ANOMALY'.

### Q73. PORT_SCAN rule?

**Answer.** features[13] > 3.5 → 'PORT_SCAN'.

### Q74. Hard rule trust impact?

**Answer.** trust forced to HARD_RULE_TRUST 0.1 and immediate QUARANTINE target, streaks reset.

### Q75. Soft anomaly downgrade?

**Answer.** score ≥ 0.70 for DOWNGRADE_WINDOWS=3 while target below current → one tier down per streak.

### Q76. Upgrade rule?

**Answer.** UPGRADE_WINDOWS=10 clean windows; QUARANTINE cannot upgrade via windows.

### Q77. VPN ports set?

**Answer.** {51820, 1194, 500, 4500, 1701, 1723, 4789}; ≥10 packets returns VPN_TUNNEL_DETECTED(n pkts).

### Q78. Do hard rules run during learning?

**Answer.** Documented yes in PHASE1_ML gateway safety boundaries.

### Q79. What is next_trust on hard?

**Answer.** Pinned next_trust hard branch returns round(0.2*old), but evaluate() overrides hard path by setting trust=0.1.

### Q80. Dec 2 likely rule?

**Answer.** Inferred PORT_SCAN from multi-port UDP entropy; trust 0.1 and Q are operator-reported; exact rule name not conclusively retained.

### Q81. Name lab LAN devices and IPs?

**Answer.** laptop 172.20.0.10, camera .11, thermostat .12, phone .13, printer .14.

### Q82. WAN services?

**Answer.** webserver 172.21.0.10, wan-sink .11, dns .12.

### Q83. How to bring lab up safely?

**Answer.** lab/scripts/prepare_mac_demo.sh or documented compose up preserving volumes.

### Q84. Why never docker compose down -v?

**Answer.** Destroys named volumes including Postgres data.

### Q85. What does enroll_lab_devices.sh do?

**Answer.** Enrols the five simulated LAN devices into the lab backend.

### Q86. MailHog role?

**Answer.** Optional SMTP sink UI on :8025 via docker-compose.mailhog.yml.

### Q87. lab_status.sh purpose?

**Answer.** Operator health summary for containers/ports without destructive actions.

### Q88. Is the lab isolated?

**Answer.** User-defined bridges with fixed subnets; attack testing must stay inside the lab.

### Q89. Firewall restart policy?

**Answer.** unless-stopped in compose.

### Q90. Where is DEMO_OPERATOR_GUIDE?

**Answer.** lab/DEMO_OPERATOR_GUIDE.md

### Q91. What happened on 2026-12-02?

**Answer.** TCP probes 20000–20019 showed 20 SYNs; UDP multi-port produced ~1236-packet COMPLETE window, score 1.0, TRUSTED→QUARANTINE trust 0.1; official API lift → CAUTIOUS; enforcement remained off.

### Q92. Mild script blocker?

**Answer.** mild_if_http_burst.ps1 needs HTTP :8080 which is filtered — do not open nft to fix.

### Q93. Prepared script directory?

**Answer.** lab/scripts/prepared_physical_attacks/

### Q94. Why UTF-8 BOM in PS1?

**Answer.** Windows PowerShell 5.1 parsing robustness for prepared scripts.

### Q95. How to verify packets on Pi?

**Answer.** Read-only tcpdump on eth1 and/or windows table COMPLETE rows — without enabling LIVE.

### Q96. Preflight script?

**Answer.** windows_preflight_validate.ps1 and pi_preflight_and_monitor.sh

### Q97. What backup was created in the demo?

**Answer.** physical-phase1.sqlite.bak.demo-20261202-152246 (operator-reported).

### Q98. After lift, which tier?

**Answer.** CAUTIOUS — never jump straight to TRUSTED.

### Q99. Must physical enforcement stay disabled?

**Answer.** Yes.

### Q100. Should agents auto-run attacks?

**Answer.** No — document only; execution requires explicit human approval.

### Q101. Why dual NICs?

**Answer.** Separate operator management from IoT observation/gateway domains.

### Q102. Why dual databases?

**Answer.** Prevent simulation state from contaminating physical observations and vice versa.

### Q103. Why pin algorithms?

**Answer.** Physical scoring must remain reproducible even if working-tree trust.py evolves (e.g. mid-band freeze differences).

### Q104. What if evaluator crashes?

**Answer.** systemd Restart=on-failure; incomplete windows possible; LIVE still off; investigate journals.

### Q105. What is export watermarking?

**Answer.** Control events helping the evaluator know when a window’s export stream is complete enough to admit COMPLETE.

### Q106. MIN_PACKETS?

**Answer.** 5 — fewer packets → incomplete/not scored as a full window.

### Q107. What is degraded sticky?

**Answer.** After IPC disconnect/loss events the evaluator may latch degraded=true even if later COMPLETE windows resume — operational false alarm risk.

### Q108. Why one-tier ML downgrades?

**Answer.** Intentional Phase 2 security correction vs jump-to-target; hard rules still jump to Q via trust 0.1.

### Q109. packet_size_semantics?

**Answer.** ipv4_total_length on physical path.

### Q110. How does the dashboard get physical devices?

**Answer.** physical_phase1_views / compat overlay merges SQLite/state into /p1/devices responses.

### Q111. Name three limitations?

**Answer.** LIVE enforcement disabled; :8080 mild path filtered; sticky degraded label; syn_only fidelity; possible missing hard-rule name in some UI rows.

### Q112. Model drift?

**Answer.** Baselines can go stale as behaviour changes; rebaseline exists for lab; physical needs careful operator procedures.

### Q113. False positives?

**Answer.** Ambient browsing or densify/IF calibration edge cases can elevate scores; hard rules are brittle thresholds.

### Q114. Scalability limit?

**Answer.** Single Pi AF_PACKET + single-writer SQLite is a lab/edge scale, not a carrier-grade cluster.

### Q115. Future improvement example?

**Answer.** Auto-clear degraded after healthy IPC; richer rule name telemetry; reachable mild target without weakening nft.

### Q116. sklearn version pin?

**Answer.** pyproject pins scikit-learn==1.6.1; incompatible pickles are rejected via model_compat gating.

### Q117. Cloud telemetry?

**Answer.** Phase A local-first; cloud routes exist as stubs/disabled paths — do not assume cloud detection.

### Q118. What tests exist?

**Answer.** pytest suite under tests/; Linux nft tests may skip on macOS.

### Q119. What is POLICY_CORRECTIONS.md?

**Answer.** Documents intentional Phase 2 policy differences such as sticky Q and one-tier ML downgrades.

### Q120. End-to-end in one breath?

**Answer.** Packets→features→hard/ML→trust→tier→DB/state→/p1→dashboard; lift via API; enforcement off.


---

# PART 19 — FUTURE IMPROVEMENTS AND LIMITATIONS

## Implemented (VERIFIED)

Dual-plane observation; pinned physical scoring; dashboard modes; Docker lab; operator lift; prepared scripts; notifications plumbing; SQLite/Postgres separation; pytest coverage for core math/policy.

## Limitations (current)

- Physical LIVE enforcement disabled by design for safe demos
- Sticky evaluator `degraded` label after IPC events can alarm falsely
- Physical flag fidelity `syn_only`
- Mild HTTP script blocked by host filter on :8080
- Hard-rule name not always obvious in every UI/DB projection
- sklearn version skew requires model_compat gating
- Single-Pi scalability / AF_PACKET + SQLite lab scale
- False positives possible from ambient traffic and brittle thresholds
- Model drift as device behaviour changes over months

## Proposed future work (NOT implemented here)

Auto-clear degraded after healthy IPC; richer rule telemetry on windows; reachable mild target without weakening nft; production HA; broader device-type ML; formal drift monitors; optional carefully governed LIVE enforcement runbooks.

---

# PART 20 — GLOSSARY AND REVISION GUIDE

## Alphabetical glossary (selected)

**AF_PACKET** — Linux L2 capture socket.  
**Anomaly score** — model output in [~0,1] used with threshold 0.70.  
**Baseline** — first 50 normal windows before model_ready.  
**CAUTIOUS** — middle trust tier.  
**COMPLETE window** — closed window meeting min packets + export integrity.  
**Contamination** — IsolationForest expected outlier fraction.  
**Densify** — synthetic expansion of baseline vectors.  
**Desired tier** — trust engine’s tier field.  
**EWMA** — exponential trust update.  
**Hard rule** — deterministic named detector.  
**INCOMPLETE window** — not admitted for full scoring.  
**Isolation Forest** — unsupervised isolations ensemble.  
**LIVE** — physical enforcement activation (forbidden in demo config).  
**Logical quarantine** — tier only, no packet drop.  
**MAC** — Ethernet hardware address; physical PK.  
**MLPRegressor AE** — sklearn autoencoder path.  
**Noise floor** — scores < 0.50 treated as clean for uplift paths.  
**nftables** — Linux packet filter framework.  
**Operator lift** — authenticated release from QUARANTINE to CAUTIOUS.  
**Phase 1 pin** — artifacts/phase1-release-pin algorithms.  
**PORT_SCAN** — entropy>3.5 hard rule.  
**QUARANTINE** — lowest sticky tier.  
**Reconstruction error** — AE input/output discrepancy.  
**SYN_FLOOD** — syn>100 hard rule.  
**TRUSTED** — highest tier.  
**VOLUME_ANOMALY** — total>5000 hard rule.  
**WAL** — SQLite write-ahead log.  
**Window** — fixed observation interval (60s physical).

## Abbreviations

IF, AE, EWMA, IPC, NIC, ACL, NAT, ARP, DNS, JWT, ORM, WAL, CIDR, SYN, UDP, TCP, ICMP, API, UI, DB, ML, VPN, BOM, PS.

## Cheat sheets

**Hardware:** eth0 mgmt 192.168.31.19; eth1 IoT GW 192.168.10.1; laptop .79 / MAC 84:2a:fd:92:ae:91.  
**Software:** Python + sklearn 1.6.1 + Scapy + SQLAlchemy/Postgres + SQLite + static Chart.js UI.  
**Networking:** dual planes 172.20/21 vs 192.168.10; AF_PACKET; Unix IPC.  
**ML:** 14 features; IF+AE; baseline 50; thr 0.70; noise 0.50.  
**API:** token in data.token; lift-quarantine; public /p1/status.  
**Tiers:** <0.4 Q; <0.75 C; else T; down 3; up 10; hard→0.1; sticky Q.

## 5-minute explanation

TrustEdge is a Pi-based edge system that watches IoT traffic each window, scores behaviour with hard rules and Isolation Forest/AE, and assigns TRUSTED/CAUTIOUS/QUARANTINE. Docker proves the algorithms safely; eth1 proves real packets into SQLite. Quarantine is logical while enforcement is off. Operators lift via authenticated API using nested data.token.

## 10-minute explanation

Add dual NICs and MAC identity; list the 14 features and three hard rules; contrast 60s physical vs lab windows; explain sticky Q and lift-to-CAUTIOUS; recount Dec 2 UDP demo numbers; emphasise safety (no LIVE, no down -v, no SQL tier edits, no nft workaround for :8080).

## One-page architecture revision

Packets on eth1 → runtime AF_PACKET → Unix export → evaluator 60s windows → features → hard/ML → trust → SQLite/state → /p1 → phase1.html. Parallel Docker path: compose devices → firewall → Postgres → same UI in Docker mode. Enforcement OFF.

---

## References (repository files)

- artifacts/phase1-release-pin/trustedge/{detection,trust,features}.py
- physical_phase1/{evaluator,storage,windows,adapter}.py
- host_capture/*
- trustedge/{phase1_compat,api,static/phase1.html,physical_*}.py
- lab/docker-compose.yml, lab/scripts/*, lab/DEMO_OPERATOR_GUIDE.md
- docs/PHASE1_ML.md, docs/TrustEdge_Complete_Technical_Documentation.md
- docs/FINAL_EXECUTION_RUNBOOK.md
- evidence/stage5.2/CAPTURE_FLOW.txt
- pyproject.toml

---



---

# PART 21 — COMPLETE MAC DEVELOPMENT AND EXECUTION GUIDE

> **Full standalone guide:** [`TrustEdge_Mac_Development_and_Deployment_Guide.md`](TrustEdge_Mac_Development_and_Deployment_Guide.md) / PDF sibling.

## Summary for the master textbook

TrustEdge Mac development uses **Python 3.11** (supported 3.10–3.13), a local `.venv`, and **no Node.js toolchain**. The UI is static HTML/JS. Docker Desktop is required only for the `lab/` Compose simulation.

### Fresh Mac path (verified commands)

```sh
cd trustedge-phase2-integration
python3.11 -m venv .venv
.venv/bin/python -m pip install -e .
.venv/bin/python -m trustedge.dashboard          # local simulation UI
# Docker lab:
cd lab && bash scripts/prepare_mac_demo.sh && bash scripts/lab_status.sh
```

Open `http://127.0.0.1:5001/phase1` (lab) or the launcher URL (simulation). Pi dashboard from Mac browser: `http://192.168.31.19:5001/phase1`.

### Environment labels

Never mix: **Mac terminal** vs **Pi SSH** vs **Windows PowerShell** vs **container shell**.

### Critical Mac cautions

- Do not copy `.venv` to the Pi.
- Do not `docker compose down -v` casually.
- AF_UNIX IPC tests need a normal (non-sandbox) Mac terminal.
- Apple Silicon: heed arm64 image pins (MailHog notes in compose).

---

# PART 22 — COMPLETE SOFTWARE TESTING AND QUALITY ASSURANCE

> **Full report:** [`TrustEdge_Testing_and_QA_Report.md`](TrustEdge_Testing_and_QA_Report.md) / PDF.

## Execution evidence (2026-12-02 10:59 UTC)

| Suite | Result |
|-------|--------|
| `compileall` | OK |
| `unittest discover` (346) | 5 AF_UNIX failures **only under sandbox**; **all 5 OK unsandboxed** |
| `pytest` ignore nft + cov | **344 passed**, **69%** line coverage (trustedge+physical_phase1+host_capture) |
| `test_nft_linux` | Skipped on macOS (requires Linux + `TRUSTEDGE_NFT_TESTS=1`) |
| Docker lab E2E | **Not run** — Docker daemon down this pass |
| Physical attacks | **Not run** |

Inventory: ~45 modules under `tests/`; **no** `.github` CI; **no** npm frontend test stack; strong ML/policy/auth/dashboard-asset coverage; weak live `collection.py` sniffer coverage (18%).

Regression minimum: parity + policy + auth + dashboard modes + unsandboxed IPC/evaluator lifecycle.

---

# PART 23 — COMPLETE SECURITY AND DATA LEAKAGE AUDIT

> **Full audit:** [`TrustEdge_Security_and_Data_Leakage_Audit.md`](TrustEdge_Security_and_Data_Leakage_Audit.md) / PDF.

## Headline findings (secrets redacted)

| ID | Severity | Issue | Fixed? |
|----|----------|-------|--------|
| SEC-01 | High | `lab/.env.bak` untracked and **not gitignored** | **Proposed only** |
| SEC-02 | Medium | HTTP JWTs on LAN | Proposed TLS/VLAN |
| SEC-03 | Info | Public `/p1/status` | Acceptable |
| SEC-04 | Medium | No CI secret scanning | Proposed |
| SEC-05 | Low/Med | Rate limiting not verified | Proposed |

Data minimization: Scapy/collection uses `store=False`; features are metadata-derived. Do not print production secrets in docs.

---

# PART 24 — FAILURE MODE AND EDGE-CASE ANALYSIS

> **Full FMEA:** [`TrustEdge_Failure_Mode_and_Recovery_Manual.md`](TrustEdge_Failure_Mode_and_Recovery_Manual.md) / PDF.

Covers hardware, network, software, ML, security, and operational modes with detection, existing protections, missing controls, and **proposed** fixes (not silently applied). Highest operational risks: sticky evaluator degraded latch, plane confusion, credential file mishandling, filtered demo ports, startup order IPC races.

---

# PART 25 — COMPLETE SYSTEM INTEGRATION AND RELEASE READINESS

## Integration matrix

| Interface | Evidence | Status |
|-----------|----------|--------|
| Frontend ↔ backend | dashboard/compat tests; static UI served by API process | OK (unit) |
| Backend ↔ DB | storage/pg tests; physical sqlite tests | OK (unit) |
| Capture ↔ exporter | host_capture tee/IPC tests | OK unsandboxed |
| Exporter ↔ evaluator | stage53 / stage5 e2e synthetic | OK unsandboxed |
| Evaluator ↔ ML/trust | phase1 ml/policy/parity | OK |
| Trust ↔ DB | physical storage tests | OK |
| DB ↔ API ↔ dashboard | compat + modes | OK (unit) |
| Auth ↔ lift | auth + compat lift paths | OK (unit) |
| Docker lab ↔ Postgres | scripts/docs | **Not re-run** (daemon down) |
| Physical ↔ SQLite | prior demos + code | Prior evidence; not re-attacked |
| Mac ↔ Pi | SSH/runbook | Operational when LAN up |

## Anti-confusion checks

| Risk | Control |
|------|---------|
| Mix Docker/physical data | Dashboard modes + CIDR docs; never enrol 192.168.10 into lab |
| Wrong DB | Separate stores by design |
| Enable LIVE | Marker + env must stay off |
| Token exposure | nested data.token; audit redaction tests |
| Payload leak | metadata-only capture design |

## Release-readiness decision

### **Ready with limitations**

**Supports:** Mac local simulation, unit/integration suite (unsandboxed), documented lab/Pi procedures, academic demo with enforcement disabled.

**Limitations blocking “Ready” unqualified:**

1. Docker lab E2E not executed this pass (daemon down).  
2. Linux nft packet-path tests skipped on Mac.  
3. SEC-01 `.env.bak` ignore/rotation not applied (awaiting approval).  
4. No CI pipeline in repo.  
5. Physical LIVE remains intentionally disabled.  
6. Sticky degraded / :8080 mild-path operational caveats remain.

---

# PART 26 — MASTER TESTING, TROUBLESHOOTING AND SECURITY DOCUMENTATION INDEX

This master PDF (Parts 1–26) is the central textbook. Supporting PDFs:

1. `docs/TrustEdge_Mac_Development_and_Deployment_Guide.pdf` — Part 21 expanded  
2. `docs/TrustEdge_Testing_and_QA_Report.pdf` — Part 22 expanded  
3. `docs/TrustEdge_Security_and_Data_Leakage_Audit.pdf` — Part 23 expanded  
4. `docs/TrustEdge_Failure_Mode_and_Recovery_Manual.pdf` — Part 24 expanded  
5. `docs/TrustEdge_Audit_Plan_Parts21-26.md` — control plan for this pass  

Also retain Parts 15–16 (deployment/troubleshooting), 18 (viva), 20 (glossary) inside this master document.

### Final concise scoreboard (2026-12-02 10:59 UTC)

| Item | Value |
|------|-------|
| Tests executed | 346 unittest + 344 pytest (nft ignored) |
| Passed | Effectively all non-skipped after unsandboxed IPC reconfirm |
| Failed (product) | 0 after unsandboxed re-run |
| Skipped | nft Linux tests on Mac; Docker E2E |
| Security findings | SEC-01..05 (see audit) |
| Data leakage | No full-payload retention by design; credential-file risk |
| Known bugs | Sticky degraded latch; mild :8080 filter interaction |
| Proposed fixes | gitignore `.env.bak`; TLS; CI secrets; degraded auto-clear |
| Fixes implemented this pass | **None** (documentation/audit only) |
| Remaining risks | Plane mix, LIVE mishap, secret commit, no CI |
| Release decision | **Ready with limitations** |

---

*End of Parts 21–26 master appendix.*

*End of TrustEdge Master Technical Documentation source.*
