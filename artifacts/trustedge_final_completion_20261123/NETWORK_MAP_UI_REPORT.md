# Network Map UI Report
**Status:** Implemented · Deployed · Marker verified (browser visual: operator should hard-refresh)

## Changes

- Wider LAN cards: `NODE_W` 220–268 by viewport; `NODE_H=78`
- Names: 2-line clamp, **no ellipsis truncation of “Living room camera” / “Hallway thermostat”**
- Meta shows **tier badge**, **trust %**, **Normal N**, **Bad N** separately
- Taller SVG (`min(72vh,780px)`); responsive breakpoints 1366 / 900
- Larger LAN zone; spacing based on card height
- API status tooltip lists subsystem diagnostics (not hidden)

## Verification

- Deployed `phase1.html` on Pi; `topo-glass-counts` present in served HTML (count=5)
- Mode isolation unchanged (Docker vs Physical filters)

## Operator check

Hard-refresh `http://192.168.31.19:5001/phase1` (cache). Confirm full device names and Normal/Bad rows on each LAN card at 1920×1080 and 1366×768.
