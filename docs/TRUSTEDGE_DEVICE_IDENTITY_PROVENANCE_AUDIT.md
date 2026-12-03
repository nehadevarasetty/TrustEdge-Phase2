# TRUSTEDGE — DEVICE IDENTITY AND BASELINE PROVENANCE AUDIT

**Audit time (UTC):** 2026-11-14T12:00Z (approx)  
**Subject MAC:** `b0:95:75:88:dd:2d`  
**Registry label:** `windows-laptop-01` / “Windows test laptop” / `192.168.10.120`  
**Operator claim:** physical Windows laptop was **not** connected to the IoT LAN during observation  
**Data handling:** No deletes, resets, retrains, frozen-algo edits, Phase 2 changes, enforcement, or Git ops  

---

## Verdict

# **INVALID ATTRIBUTION — WINDOWS BELONG TO ANOTHER SOURCE**

The persisted baseline windows are **real eth1 observations** of Ethernet source MAC `b0:95:75:88:dd:2d` with IPv4 source `192.168.10.120`. They are **not** Docker Simulation traffic.

They are **not verified** as the operator’s Windows laptop. Live endpoint fingerprinting and traffic shape contradict a Windows client, while the dashboard/registry **name** “Windows test laptop” comes from a **static registry enrollment**, not from proven host identity.

**All existing baseline rows are PRESERVED.** Treat them as **invalid for “physical Windows laptop” training decisions** until independent laptop identity is proven.

---

## 1. Registry vs learning path

| Fact | Evidence |
|------|----------|
| MAC present in `/etc/trustedge/devices.json` | **Yes** — manually enrolled `windows-laptop-01` → mac `b0:95:75:88:dd:2d`, ip `192.168.10.120`, role `test-client` |
| Learned solely from traffic? | **No** for the human name — Phase 2 reports `identity_source=registry`, `registered=True`, `registered_role=test-client` |
| Physical evaluator enrollment | MAC appears when export envelopes carry `source_mac`; name/IP overlay comes from registry in dashboard views |
| Duplicate MAC in Docker lab | **No** — lab laptop is `172.20.0.10` / `02:42:ac:14:00:0a` (different L2/L3 plane) |

**Conclusion:** Calling the device “the laptop” is a **registry label**, not a verified hardware identity.

---

## 2. MAC attribution chain (code)

```text
AF_PACKET on eth1 (Phase 2 LinuxAFPacketCapture)
  → parse_ethernet_frame(): Ethernet source MAC bytes → PacketMetadata.source_mac
  → Phase2-primary queue → Phase 1 export envelope {source_mac, source_ip, …}
  → physical_phase1.adapter.adapt_envelope() normalizes source_mac (MAC-primary)
  → DeviceWindows keyed by MAC
  → COMPLETE window → append_baseline(mac, …) / baseline_vectors row
```

| Stage | Source of MAC |
|-------|----------------|
| Frame parse | `capture.collector.parse_ethernet_frame` — **L2 eth source**, not registry |
| Export | Copies `PacketMetadata.source_mac` |
| Adapter | Requires/normalizes `source_mac`; IP is separate (`src`) |
| Baseline persistence | SQLite `baseline_vectors.mac` + `devices.last_ip` |

Capture interface is configured `lan_interface = "eth1"` only (confirmed in runtime logs). **No second AF_PACKET reader.**

---

## 3. Baseline windows — full inventory (PRESERVED)

At audit time the MAC has **9** baseline vectors (not only four). The originally reported “4/50” were the first four; learning continued afterward. **None were deleted.**

### 3.1 First four baseline windows (originally reported)

| # | DB id | Start (UTC) | End (UTC) | MAC | last_ip (device) | Packets (feature) | Bytes (feature) | COMPLETE window id | Completeness |
|---|------:|-------------|-----------|-----|------------------|------------------:|----------------:|-------------------:|--------------|
| 1 | baseline 1 | 2026-11-14T11:48:00Z | 11:49:00Z | `b0:95:75:88:dd:2d` | `192.168.10.120` | 10 | 1482 | windows id **32** | COMPLETE / `complete` |
| 2 | baseline 2 | 2026-11-14T11:49:00Z | 11:50:00Z | same | `192.168.10.120` | 53 | 8386 | **34** | COMPLETE / `complete` |
| 3 | baseline 3 | 2026-11-14T11:50:00Z | 11:51:00Z | same | `192.168.10.120` | 54 | 8470 | **37** | COMPLETE / `complete` |
| 4 | baseline 4 | 2026-11-14T11:51:00Z | 11:52:00Z | same | `192.168.10.120` | 54 | 8446 | **40** | COMPLETE / `complete` |

### 3.2 Per-window feature / protocol shape (all four)

Common pattern on windows 1–4 (and later 5–9):

| Feature | Typical value | Implication |
|---------|---------------|-------------|
| `tcp_fraction` | **0.0** | No TCP in window |
| `udp_fraction` | ~0.68–0.70 | Dominated by UDP |
| `icmp_fraction` | ~0.30 | Large ICMP share |
| `syn_count` | **0** | No TCP SYNs |
| `unique_dports` | **3** | Narrow service set |
| Packet cadence | ~53–54 / 60s after window 1 | Metronomic, not interactive desktop |

This shape matches **DHCP/DNS/UDP + ICMP chatter**, not a normal Windows workstation session.

### 3.3 Fields not stored per window (limits)

| Requested field | Availability |
|-----------------|--------------|
| Per-packet source IPs inside the window | **Not persisted** in `windows` / `baseline_vectors` (only aggregate features + device `last_ip`) |
| Source interface per packet | **Not persisted**; process-level capture is **eth1 only** |
| Exact export sequence range per window | **Not persisted** in SQLite |
| Watermark seq at completion | **Not persisted**; completeness inferred from `state=COMPLETE` + `reason=complete` after evaluator watermark logic |

---

## 4. Was traffic genuinely on eth1?

| Check | Result |
|-------|--------|
| Runtime capture iface | `lan_interface=eth1` (logs + config) |
| Docker lab subnet | `172.20.0.0/24` / MAC `02:42:…` — **disjoint** from `192.168.10.120` / `b0:95:75:88:dd:2d` |
| ARP on eth1 | `192.168.10.120 lladdr b0:95:75:88:dd:2d REACHABLE` on **dev eth1** |
| dnsmasq DHCP | `DHCPREQUEST(eth1) 192.168.10.120 b0:95:75:88:dd:2d` / `DHCPACK(eth1)` — **~every 10s** (~180 requests / 30 min) |
| Lease record | `b0:95:75:88:dd:2d 192.168.10.120 hostname=[*] clientid=01:b0:95:75:88:dd:2d` |

**Conclusion:** Packets attributed to this MAC were **genuinely observed on the IoT LAN path (eth1)**, not on Docker bridges.

---

## 5. Is the endpoint the physical Windows laptop?

| Probe | Observation | Windows laptop expectation |
|-------|-------------|----------------------------|
| ICMP TTL | **64** (stable) | Typically **128** on Windows |
| TCP/445 (SMB) | Connection refused | Often present or filtered differently on Win LAN hosts |
| TCP/135 (RPC) | Connection refused | Common on Windows |
| DHCP hostname | `*` (empty) | Often a computer name |
| DHCP behavior | REQUEST storm ~0.1 Hz on eth1 | Unusual for an idle/disconnected laptop |
| OUI `b0:95:75` | Commonly associated with **Samsung** equipment (not a Windows PC OUI proof by itself) | Registry claims Windows PC |
| Operator statement | Laptop **not connected** | Conflicts with “this is my laptop” |

**Conclusion:** Live L3/L4 fingerprint and operator statement **reject** attribution to the physical Windows laptop. An unidentified host (or radio/client) on eth1 is using MAC `b0:95:75:88:dd:2d` and IP `192.168.10.120`.

---

## 6. Validity classification of stored windows

| Class | Windows | Disposition |
|-------|---------|-------------|
| **Valid eth1 MAC observations** | All COMPLETE + INCOMPLETE rows for `b0:95:75:88:dd:2d` | **Preserve** — real capture evidence |
| **Valid “Windows laptop” baselines** | None of the 9 `baseline_vectors` rows | **Invalid attribution** — must not train/score as that laptop |
| **Docker contamination** | None detected for this MAC | N/A |
| **Stale Phase 2-only ghost** | No — DHCP/ARP/export contemporaneous with windows | N/A |

Incomplete historical rows (`sequence_gap`, `watermark_incomplete`) remain preserved; they never entered baseline.

---

## 7. Current learning state (for operator awareness)

At audit sampling:

- `devices.baseline_count` for this MAC had advanced to **9** (still LEARNING).  
- `models` table: still **empty** for this MAC (no IF train yet).  
- Observation export may still be ON globally — **this audit did not change it**.

**Directive:** Do **not** treat further baselines for this MAC as laptop-valid until identity is independently verified (e.g. known Windows host online, matching hostname, SMB/TTL/OS evidence, and operator confirmation). Prefer a separately authorized pause of physical learning/export if continued contamination is unacceptable.

---

## 8. Safety / non-actions confirmed

- No data deleted or reset  
- No model retrain  
- No frozen algorithm changes  
- No Phase 2 logic changes  
- Physical enforcement remains disabled  
- Observation evidence preserved  
- No Git operations  
- No nftables/routing changes  

---

## 9. Summary answer to the investigation questions

| Question | Answer |
|----------|--------|
| Where did the four windows originate? | eth1 AF_PACKET → Phase 1 export → COMPLETE windows → `baseline_vectors` for MAC `b0:95:75:88:dd:2d` |
| Source IP? | Device `last_ip` **192.168.10.120**; features imply UDP/ICMP-heavy flows to a few destinations (exact per-packet IPs not stored) |
| Source interface? | **eth1** (capture configuration + DHCP/ARP on eth1) |
| Sequence/watermark? | Not stored per window; completeness marked `COMPLETE`/`complete` after watermark-aware evaluator logic |
| Genuine eth1 capture? | **Yes** |
| Actual Windows laptop? | **No — not verified; evidence indicates another eth1 client using the same MAC/IP / registry label** |

**Stopped** after producing this audit.