# Remaining limitations (Stage 6.2)

1. **No live Raspberry Pi validation** — AF_PACKET, CAP_NET_RAW, ARM64 sklearn parity, systemd install unproven.  
2. **Host wire not git-committed** — freeze record + hashes exist; operator must commit/tag under separate process.  
3. **Two pre-existing suite failures** — auth refresh + nft ordering (Phase 2 gateway/auth).  
4. **Subprocess DEGRADED** — weaker than in-process; FAILED used on process exit.  
5. **Synthetic E2E ≠ live traffic** — do not treat local PASS as eth1 proof.  
6. **Export must stay OFF** on Pi until Phase D authorization.
