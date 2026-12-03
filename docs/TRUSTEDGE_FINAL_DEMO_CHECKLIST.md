# TRUSTEDGE — FINAL DEMO CHECKLIST

**Audience:** Academic / viva demonstration  
**Plane:** Physical observation (`eth1` / `192.168.10.0/24`)  
**Laptop under demo:** `84:2a:fd:92:ae:91` @ `192.168.10.79`  
**Do not:** enable enforcement, lift quarantine, retrain, restart services, edit DB, or inject attack traffic  

---

## A. Preflight (2–3 min)

On the operator machine:

```bash
ssh rpi 'hostname; ip -br addr show eth0 eth1'
ssh rpi 'systemctl is-active trustedge-runtime.service trustedge-phase1-evaluator.service'
ssh rpi 'systemctl show trustedge-runtime.service trustedge-phase1-evaluator.service -p NRestarts --value'
```

Expect: services **active**, `NRestarts` **0**.

---

## B. Prove the laptop is on the IoT LAN

```bash
ssh rpi 'ip neigh show dev eth1 | grep -i 84:2a:fd:92:ae:91'
ssh rpi 'sudo timeout 8 tcpdump -ni eth1 ether host 84:2a:fd:92:ae:91 -c 20'
```

Expect: neighbor MAC/IP match; live packets.  
If absent: stop — do not substitute another MAC.

Registry check:

```bash
ssh rpi 'python3 -c "import json; d=json.load(open(\"/etc/trustedge/devices.json\")); print(d.get(\"windows-laptop-01\"))"'
```

---

## C. Show dual-plane safety (enforcement off)

```bash
ssh rpi 'grep CapEff /proc/$(systemctl show -p MainPID --value trustedge-phase1-evaluator.service)/status'
ssh rpi 'sudo nft list set inet trustedge quarantine_mac; sudo nft list chain inet trustedge 2>/dev/null | grep -n quarantine || true'
```

Or from prior evidence pattern: empty `quarantine_mac` set and drop counter **0**.

In physical state JSON / SQLite: `enforcement_available=false`.

**Talking point:** Physical Phase 1 scores observation only; CapEff=0; no active quarantine drops.

---

## D. Show baseline + model (physical SQLite)

```bash
ssh rpi 'sqlite3 /var/lib/trustedge/physical-phase1.sqlite "SELECT COUNT(*) FROM baseline_vectors WHERE mac='\''84:2a:fd:92:ae:91'\'';"'
ssh rpi 'sqlite3 /var/lib/trustedge/physical-phase1.sqlite "SELECT mac, length(blob), json_extract(metadata,\"$.sklearn_version\") FROM models WHERE mac='\''84:2a:fd:92:ae:91'\'';"'
```

Expect: baseline **50**; sklearn **1.9.0**.

---

## E. Show live trust / tier / streak (SQLite ↔ JSON)

```bash
ssh rpi 'sqlite3 /var/lib/trustedge/physical-phase1.sqlite "SELECT mac,last_ip,trust,desired_tier,normal_streak,anomaly_streak,baseline_count,model_ready,enforcement_available FROM devices WHERE mac='\''84:2a:fd:92:ae:91'\'';"'
ssh rpi 'python3 -c "import json; s=json.load(open(\"/var/lib/trustedge/physical-phase1-state.json\")); d=[x for x in s.get(\"devices\",s) if isinstance(x,dict) and x.get(\"mac\")==\"84:2a:fd:92:ae:91\"]; print(d[0] if d else s)"'
```

**Recorded final demo end-state (15 Nov 2026 reconnect):**  
trust **0.9512**, tier **QUARANTINE**, normal_streak **3**, baseline **50**, enforcement **false**.

Compare fields aloud: SQLite must match JSON.

---

## F. Show recent scored windows

```bash
ssh rpi 'sqlite3 -header -column /var/lib/trustedge/physical-phase1.sqlite "SELECT id, datetime(window_start,\"unixepoch\",\"localtime\") AS start, packet_count, score, state, reason FROM windows WHERE mac='\''84:2a:fd:92:ae:91'\'' AND state='\''COMPLETE'\'' ORDER BY id DESC LIMIT 12"'
```

**Talking point:** COMPLETE + scored windows with ML scores; baseline remains 50.

---

## G. Dashboard UI (authenticated operator only)

1. On the Pi or via SSH tunnel: open `http://127.0.0.1:8080/` (or the lab-published Phase 1 UI URL).  
2. Log in with the operator account (do **not** bypass auth).  
3. Select physical / Phase 1 device view for `84:2a:fd:92:ae:91`.  
4. Point to trust, tier, baseline progress, and recent windows.

**Known limitation:** unauthenticated `GET /api/state` returns **401**. If login is unavailable in the room, use SQLite/JSON from sections E–F as the source of truth.

---

## H. Narrative for examiners (30–60 s)

1. **Identity:** Real laptop MAC/IP on `eth1`, not the other LAN host.  
2. **Baseline:** 50 clean COMPLETE windows → on-Pi sklearn 1.9.0 model.  
3. **Scoring:** Live COMPLETE windows scored; trust EWMA updates.  
4. **Recovery vs quarantine:** Trust recovered from 0.1 toward ~0.95; `normal_streak` reached 10; tier stayed QUARANTINE by design (operator release only).  
5. **TRUSTED:** Not claimed for this demo run.  
6. **Safety:** CapEff=0, enforcement false, empty quarantine set, zero drops; Phase 2 capture primary.

---

## I. Evidence files to keep open

| File | Use |
|------|-----|
| `docs/TRUSTEDGE_FINAL_SUBMISSION_REPORT.md` | Overall dual verdict |
| `docs/TRUSTEDGE_FINAL_LIVE_DEMONSTRATION_REPORT.md` | Timeline + window table |
| `docs/TRUSTEDGE_FINAL_POST_COMMISSIONING_AUDIT.md` | Class A PASS |
| `docs/assets/te_demo_observe_reconnect2.log` | Raw poll evidence |

---

## J. Stop conditions

- Laptop MAC absent on `eth1` → stop; do not demo another device as the laptop.  
- Any urge to “fix” tier to TRUSTED → refuse; document actual tier.  
- Any urge to enable nft quarantine for show → refuse; enforcement stays off.
