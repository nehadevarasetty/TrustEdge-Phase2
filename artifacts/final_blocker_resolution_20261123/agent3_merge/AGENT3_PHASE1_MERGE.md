# Agent 3 → Lead: minimal `phase1.html` patch (after Agent 1 merges)

**Do not apply until Agent 1’s `phase1.html` work is merged.** Agent 3 owns only `trust_timeline.js` + tests; these call-site edits are for the lead.

## Why

Timeline first paint was blank (Chart.js default 300×150 / zero-size `getImageData`) when `#page-timeline` was still `display:none` or mid-layout. `trust_timeline.js` now:

- Defers Chart construction until the wrap is measurable (`ResizeObserver` + `MutationObserver` + pending paint)
- Exposes `TrustTimeline.runAfterTimelineReady` / `ctl.notifyHostVisible` / `ctl.renderWhenReady`
- Removes arbitrary `setTimeout(…, 600)` layout delays

Phase1 should call those helpers instead of bare double-`requestAnimationFrame` + `forceResize`.

## Patch A — `showPage` timeline branch

**Replace:**

```javascript
      if (name === 'timeline') {
        // Wait for .page.active layout so Chart.js does not init at 0x0.
        requestAnimationFrame(function () {
          requestAnimationFrame(function () {
            rebuildTimelineChart(true).then(function () {
              const ctl = _timelineCtl();
              if (ctl) ctl.forceResize();
            }).catch(function () { /* ignore */ });
          });
        });
      }
```

**With:**

```javascript
      if (name === 'timeline') {
        var canvas = document.getElementById('timeline-chart');
        if (window.TrustTimeline && TrustTimeline.runAfterTimelineReady) {
          TrustTimeline.runAfterTimelineReady(canvas, function () {
            return rebuildTimelineChart(true).then(function () {
              var ctl = _timelineCtl();
              if (ctl) ctl.notifyHostVisible();
            });
          }).catch(function () { /* ignore */ });
        } else {
          rebuildTimelineChart(true);
        }
      }
```

## Patch B — `setDashboardMode` when already on timeline

**Replace** the nested double-`requestAnimationFrame` block that calls `rebuildTimelineChart(true)` + `forceResize` **with the same `runAfterTimelineReady` pattern** as Patch A (keep the `if (pageId === 'timeline')` guard).

## Patch C (optional, stronger) — `rebuildTimelineChart` paint call

**Replace:**

```javascript
        ctl.render(datasets, domain.xMin, domain.xMax, {
          animate: true,
          entrance: !!force,
          duration: force ? 1800 : 650,
        });
```

**With:**

```javascript
        var paintOpts = {
          animate: true,
          entrance: !!force,
          duration: force ? 1800 : 650,
        };
        if (typeof ctl.renderWhenReady === 'function') {
          return ctl.renderWhenReady(datasets, domain.xMin, domain.xMax, paintOpts);
        }
        ctl.render(datasets, domain.xMin, domain.xMax, paintOpts);
```

## Verify (Docker + Physical) — first paint

1. Open dashboard, sign in.
2. **Docker simulation:** click **Trust Timeline** once (cold). Chart must show trust lines immediately — not a blank / 300×150 stub. No need to resize the window.
3. Leave timeline, open Overview, return to Trust Timeline — entrance redraw OK, still full-size.
4. Switch **Physical observation** while on Timeline (or open Timeline after switch). Series stay mode-scoped; chart fills the wrap; anomaly scores are **not** plotted as trust.
5. DevTools: `#timeline-chart` bitmap size ≈ wrap content box (≫ 300×150); no `getImageData` / zero-size console errors on first nav.

## Files (Agent 3 worktree)

- `trustedge/static/trust_timeline.js`
- `tests/test_trust_timeline_js.py`
- Branch: `agent3-trust-timeline` @ `/Users/nihaarikapv/cursor/trustedge-agent3-trust-timeline`
