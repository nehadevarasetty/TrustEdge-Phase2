/**
 * Trust Timeline — data prep + Chart.js lifecycle for Phase 1 dashboard.
 * Visual style mirrors the Network Load overview chart: smooth multi-series
 * line graph, subtle grid, polished hover + draw animations.
 * Does not invent trust scores or transitions; only transforms backend rows.
 */
(function (root, factory) {
  var api = factory();
  if (typeof module === 'object' && module.exports) {
    module.exports = api;
  }
  root.TrustTimeline = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  // Break the line only across long outages (not normal 60s windows).
  var GAP_MS = 12 * 60 * 1000;
  var MAX_POINTS = 120;
  var TIER_COLORS = {
    TRUSTED: '#22c55e',
    CAUTIOUS: '#f59e0b',
    QUARANTINE: '#ef4444',
    LEARNING: '#818cf8',
  };
  // Very light bands — Network Load has none; keep a whisper of tier context.
  var BANDS = [
    { tier: 'QUARANTINE', y0: 0, y1: 0.4, fill: 'rgba(239,68,68,0.045)' },
    { tier: 'CAUTIOUS', y0: 0.4, y1: 0.75, fill: 'rgba(245,158,11,0.045)' },
    { tier: 'TRUSTED', y0: 0.75, y1: 1, fill: 'rgba(34,197,94,0.045)' },
  ];

  function parseTsMs(raw) {
    if (raw == null || raw === '') return null;
    if (typeof raw === 'number' && Number.isFinite(raw)) return raw;
    var s = String(raw).trim().replace(' ', 'T');
    if (!s.endsWith('Z') && s.indexOf('+') < 0 && !/[+-]\d{2}:\d{2}$/.test(s)) {
      s += 'Z';
    }
    var d = new Date(s);
    var ms = d.getTime();
    return Number.isNaN(ms) ? null : ms;
  }

  function tierFromScore(score) {
    var y = Number(score);
    if (!Number.isFinite(y)) return null;
    if (y >= 0.75) return 'TRUSTED';
    if (y >= 0.4) return 'CAUTIOUS';
    return 'QUARANTINE';
  }

  function normalizeTier(raw) {
    if (raw == null || raw === '') return null;
    var t = String(raw).toUpperCase();
    if (t === 'TRUSTED' || t === 'CAUTIOUS' || t === 'QUARANTINE' || t === 'LEARNING') return t;
    return null;
  }

  /**
   * Convert backend history rows into sorted, deduped {x,y,tier,reason} points.
   * Duplicate timestamps keep the last value. Invalid / missing trust skipped.
   */
  function normalizeHistoryPoints(rows) {
    var byX = Object.create(null);
    var order = [];
    (rows || []).forEach(function (pt) {
      if (!pt || typeof pt !== 'object') return;
      // Never plot anomaly_score rows on the trust axis.
      if (pt.value_kind === 'anomaly_score') return;
      var raw = pt.ts != null ? pt.ts : pt.timestamp;
      var trust = pt.trust != null ? pt.trust : pt.trust_score;
      var x = parseTsMs(raw);
      var y = trust == null ? NaN : Number(trust);
      if (x == null || !Number.isFinite(y)) return;
      var tier = normalizeTier(pt.tier) || tierFromScore(y);
      var key = String(x);
      if (!(key in byX)) order.push(x);
      byX[key] = {
        x: x,
        y: y,
        tier: tier,
        reason: pt.reason || null,
        anomaly: pt.anomaly != null ? pt.anomaly : (pt.score != null ? pt.score : null),
        value_kind: 'trust',
      };
    });
    order.sort(function (a, b) { return a - b; });
    var points = order.map(function (x) { return byX[String(x)]; });
    if (points.length > MAX_POINTS) points = points.slice(-MAX_POINTS);
    return points;
  }

  /**
   * Anomaly-score observations (physical windows without trust snapshots).
   * Plotted as a separate dashed series — never labelled as trust.
   */
  function normalizeAnomalyPoints(rows) {
    var byX = Object.create(null);
    var order = [];
    (rows || []).forEach(function (pt) {
      if (!pt || typeof pt !== 'object') return;
      var kind = pt.value_kind;
      var anomaly = pt.anomaly != null ? pt.anomaly : pt.score;
      // Prefer explicit anomaly rows; also accept trust=null with anomaly present.
      if (kind === 'trust') return;
      if (anomaly == null) return;
      if (kind !== 'anomaly_score' && (pt.trust != null || pt.trust_score != null)) return;
      var raw = pt.ts != null ? pt.ts : pt.timestamp;
      var x = parseTsMs(raw);
      var y = Number(anomaly);
      if (x == null || !Number.isFinite(y)) return;
      var key = String(x);
      if (!(key in byX)) order.push(x);
      byX[key] = {
        x: x,
        y: y,
        tier: null,
        reason: pt.reason || null,
        anomaly: y,
        value_kind: 'anomaly_score',
      };
    });
    order.sort(function (a, b) { return a - b; });
    var points = order.map(function (x) { return byX[String(x)]; });
    if (points.length > MAX_POINTS) points = points.slice(-MAX_POINTS);
    return points;
  }

  /**
   * Insert null-y break points so Chart.js does not draw across large gaps.
   */
  function withGapBreaks(points, gapMs) {
    gapMs = gapMs == null ? GAP_MS : gapMs;
    if (!points || !points.length) return [];
    var out = [points[0]];
    for (var i = 1; i < points.length; i++) {
      var prev = points[i - 1];
      var cur = points[i];
      if (cur.x - prev.x > gapMs) {
        out.push({ x: prev.x + 1, y: null, tier: null, _gap: true });
        out.push({ x: cur.x - 1, y: null, tier: null, _gap: true });
      }
      out.push(cur);
    }
    return out;
  }

  /**
   * Tier-change events → scatter markers (kept for tests / optional overlays).
   */
  function normalizeTransitions(rows, deviceIp) {
    var out = [];
    (rows || []).forEach(function (ev) {
      if (!ev) return;
      var ip = ev.device || ev.ip || ev.target;
      if (deviceIp && ip && ip !== deviceIp) return;
      var x = parseTsMs(ev.ts != null ? ev.ts : ev.timestamp);
      var trust = ev.trust != null ? ev.trust : ev.trust_score;
      var y = trust == null ? NaN : Number(trust);
      if (x == null) return;
      if (!Number.isFinite(y)) {
        y = tierFromScoreMid(normalizeTier(ev.new_tier) || normalizeTier(ev.new_state));
      }
      if (!Number.isFinite(y)) return;
      out.push({
        x: x,
        y: y,
        old_tier: normalizeTier(ev.old_tier) || normalizeTier(ev.previous),
        new_tier: normalizeTier(ev.new_tier) || normalizeTier(ev.new_state),
        reason: ev.reason || null,
      });
    });
    out.sort(function (a, b) { return a.x - b.x; });
    return out;
  }

  function tierFromScoreMid(tier) {
    if (tier === 'TRUSTED') return 0.875;
    if (tier === 'CAUTIOUS') return 0.575;
    if (tier === 'QUARANTINE') return 0.2;
    if (tier === 'LEARNING') return 0.5;
    return NaN;
  }

  function annotateTransitions(points, transitions) {
    if (!points || !points.length || !transitions || !transitions.length) return points || [];
    return points.map(function (p) {
      if (!p || p.y == null || p._gap) return p;
      for (var i = 0; i < transitions.length; i++) {
        if (Math.abs(transitions[i].x - p.x) <= 90000) {
          return {
            x: p.x,
            y: p.y,
            tier: p.tier,
            reason: transitions[i].reason || p.reason,
            anomaly: p.anomaly,
            _tierChange: true,
            old_tier: transitions[i].old_tier,
            new_tier: transitions[i].new_tier,
          };
        }
      }
      return p;
    });
  }

  function domainFromPoints(datasets) {
    var xMin = Infinity;
    var xMax = -Infinity;
    var count = 0;
    (datasets || []).forEach(function (ds) {
      (ds.data || []).forEach(function (p) {
        if (!p || p.y == null || p._gap) return;
        if (p.x < xMin) xMin = p.x;
        if (p.x > xMax) xMax = p.x;
        count += 1;
      });
    });
    if (!count) return null;
    if (xMax < xMin + 60000) xMax = xMin + 60000;
    var pad = Math.max(30000, (xMax - xMin) * 0.04);
    return { xMin: xMin - pad, xMax: xMax + pad, count: count };
  }

  function pointColors(points, stroke) {
    return (points || []).map(function (p) {
      if (!p || p.y == null) return 'transparent';
      return TIER_COLORS[p.tier] || stroke;
    });
  }

  /**
   * Network-Load-style smooth line. Optional transitionRows mark tier-change
   * vertices as small hoverable points (no separate scatter series clutter).
   */
  function buildDeviceDataset(label, ip, historyRows, color, transitionRows) {
    var normalized = normalizeHistoryPoints(historyRows);
    var data = withGapBreaks(normalized, GAP_MS);
    if (transitionRows && transitionRows.length) {
      data = annotateTransitions(data, normalizeTransitions(transitionRows, ip));
    }
    return {
      label: label || ip,
      _deviceIp: ip,
      _kind: 'score',
      data: data,
      borderColor: color,
      backgroundColor: color,
      fill: false,
      pointBackgroundColor: color,
      pointBorderColor: '#0b0f17',
      pointBorderWidth: 1,
      pointRadius: function (ctx) {
        var v = ctx.raw;
        if (!v || v.y == null) return 0;
        return v._tierChange ? 4 : 0;
      },
      pointHoverRadius: 5,
      borderWidth: 2,
      tension: 0.25,
      stepped: false,
      spanGaps: false,
      showLine: true,
      order: 2,
    };
  }

  function buildAnomalyDataset(label, ip, historyRows, color) {
    var normalized = normalizeAnomalyPoints(historyRows);
    var data = withGapBreaks(normalized, GAP_MS);
    return {
      label: (label || ip) + ' · anomaly (not trust)',
      _deviceIp: ip,
      _kind: 'anomaly',
      data: data,
      borderColor: color,
      backgroundColor: 'transparent',
      borderDash: [5, 4],
      fill: false,
      pointBackgroundColor: color,
      pointBorderColor: '#0b0f17',
      pointBorderWidth: 1,
      pointRadius: 0,
      pointHoverRadius: 4,
      borderWidth: 1.5,
      tension: 0.2,
      stepped: false,
      spanGaps: false,
      showLine: true,
      order: 2.5,
    };
  }

  function buildTransitionDataset(label, ip, transitionRows, color) {
    var data = normalizeTransitions(transitionRows, ip);
    return {
      label: (label || ip) + ' · tier change',
      _deviceIp: ip,
      _kind: 'transition',
      data: data,
      type: 'scatter',
      showLine: false,
      pointRadius: 4,
      pointHoverRadius: 6,
      pointStyle: 'rectRot',
      borderWidth: 1.5,
      borderColor: '#e8edf7',
      backgroundColor: color,
      order: 1,
    };
  }

  function buildThresholdDatasets(xMin, xMax) {
    return [
      {
        label: 'TRUSTED ≥ 0.75',
        _kind: 'threshold',
        data: [{ x: xMin, y: 0.75 }, { x: xMax, y: 0.75 }],
        borderColor: 'rgba(34,197,94,0.35)',
        borderDash: [6, 4],
        borderWidth: 1,
        pointRadius: 0,
        backgroundColor: 'transparent',
        tension: 0,
        order: 3,
      },
      {
        label: 'CAUTIOUS ≥ 0.40',
        _kind: 'threshold',
        data: [{ x: xMin, y: 0.4 }, { x: xMax, y: 0.4 }],
        borderColor: 'rgba(239,68,68,0.3)',
        borderDash: [6, 4],
        borderWidth: 1,
        pointRadius: 0,
        backgroundColor: 'transparent',
        tension: 0,
        order: 3,
      },
    ];
  }

  var trustBandsPlugin = {
    id: 'trustBands',
    beforeDraw: function (chart) {
      var yScale = chart.scales.y;
      var area = chart.chartArea;
      if (!yScale || !area) return;
      var ctx = chart.ctx;
      BANDS.forEach(function (band) {
        var top = yScale.getPixelForValue(band.y1);
        var bottom = yScale.getPixelForValue(band.y0);
        ctx.save();
        ctx.fillStyle = band.fill;
        ctx.fillRect(area.left, top, area.right - area.left, bottom - top);
        ctx.restore();
      });
    },
  };

  var crosshairPlugin = {
    id: 'trustCrosshair',
    afterDraw: function (chart) {
      var tooltip = chart.tooltip;
      if (!tooltip || !tooltip.getActiveElements || !tooltip.getActiveElements().length) return;
      var active = tooltip.getActiveElements()[0];
      if (!active || !active.element) return;
      var x = active.element.x;
      var area = chart.chartArea;
      if (!area || x < area.left || x > area.right) return;
      var ctx = chart.ctx;
      ctx.save();
      ctx.beginPath();
      ctx.moveTo(x, area.top);
      ctx.lineTo(x, area.bottom);
      ctx.lineWidth = 1;
      ctx.strokeStyle = 'rgba(148,163,184,0.55)';
      ctx.setLineDash([4, 3]);
      ctx.stroke();
      ctx.restore();
    },
  };

  /** Soft breathing rings on tier-change vertices (needs controller pulse timer). */
  var tierPulsePlugin = {
    id: 'tierPulse',
    afterDatasetsDraw: function (chart) {
      var t = Date.now() / 1000;
      var ctx = chart.ctx;
      (chart.data.datasets || []).forEach(function (ds, di) {
        if (!ds || ds._kind !== 'score') return;
        var meta = chart.getDatasetMeta(di);
        if (!meta || !meta.data) return;
        meta.data.forEach(function (el, i) {
          var raw = ds.data[i];
          if (!raw || !raw._tierChange || !el || raw.y == null) return;
          var wave = 0.5 + 0.5 * Math.sin(t * 2.6 + i * 0.7);
          var radius = 5 + wave * 5;
          ctx.save();
          ctx.beginPath();
          ctx.arc(el.x, el.y, radius, 0, Math.PI * 2);
          ctx.strokeStyle = ds.borderColor || '#38bdf8';
          ctx.globalAlpha = 0.2 + wave * 0.35;
          ctx.lineWidth = 2;
          ctx.stroke();
          ctx.beginPath();
          ctx.arc(el.x, el.y, 3, 0, Math.PI * 2);
          ctx.fillStyle = ds.borderColor || '#38bdf8';
          ctx.globalAlpha = 0.85;
          ctx.fill();
          ctx.restore();
        });
      });
    },
  };

  /**
   * Progressive left→right line draw (Chart.js progressive-line pattern).
   * Staggers datasets so each device cascades in.
   */
  function progressiveAnimations(entrance) {
    if (!entrance) {
      return {
        x: { type: 'number', duration: 550, easing: 'easeInOutQuart' },
        y: { type: 'number', duration: 650, easing: 'easeInOutQuart' },
        colors: {
          type: 'color',
          duration: 450,
          easing: 'easeOutQuart',
          from: 'transparent',
        },
      };
    }
    var step = 28;
    return {
      x: {
        type: 'number',
        easing: 'linear',
        duration: step,
        from: NaN,
        delay: function (ctx) {
          if (ctx.type !== 'data' || !ctx.dataset || ctx.dataset._kind !== 'score') return 0;
          if (ctx.xStarted) return 0;
          ctx.xStarted = true;
          return ctx.dataIndex * step + (ctx.datasetIndex || 0) * 160;
        },
      },
      y: {
        type: 'number',
        easing: 'easeOutQuad',
        duration: step,
        from: function (ctx) {
          if (ctx.type !== 'data' || !ctx.chart || !ctx.chart.scales || !ctx.chart.scales.y) {
            return;
          }
          if (!ctx.dataset || ctx.dataset._kind !== 'score') return;
          if (ctx.index === 0) {
            return ctx.chart.scales.y.getPixelForValue(0.5);
          }
          try {
            return ctx.chart
              .getDatasetMeta(ctx.datasetIndex)
              .data[ctx.index - 1]
              .getProps(['y'], true).y;
          } catch (e) {
            return ctx.chart.scales.y.getPixelForValue(0.5);
          }
        },
        delay: function (ctx) {
          if (ctx.type !== 'data' || !ctx.dataset || ctx.dataset._kind !== 'score') return 0;
          if (ctx.yStarted) return 0;
          ctx.yStarted = true;
          return ctx.dataIndex * step + (ctx.datasetIndex || 0) * 160;
        },
      },
      colors: {
        type: 'color',
        duration: 600,
        easing: 'easeOutQuart',
        from: 'transparent',
        delay: function (ctx) {
          if (!ctx.dataset || ctx.dataset._kind !== 'score') return 0;
          return (ctx.datasetIndex || 0) * 120;
        },
      },
    };
  }

  function formatTooltipLines(item) {
    var raw = item.raw || {};
    if (raw.y == null) return null;
    var lines = [];
    var when = new Date(raw.x);
    lines.push(Number.isNaN(when.getTime()) ? String(raw.x) : when.toLocaleString());
    var kind = (item.dataset && item.dataset._kind) || raw.value_kind;
    if (kind === 'anomaly' || raw.value_kind === 'anomaly_score') {
      lines.push('Anomaly score: ' + Number(raw.y).toFixed(3) + ' (not trust)');
      if (raw.reason) lines.push('Reason: ' + raw.reason);
      return lines;
    }
    lines.push('Trust score: ' + Number(raw.y).toFixed(3));
    if (item.dataset && item.dataset._kind === 'transition') {
      lines.push(
        'State: ' +
          (raw.old_tier || '?') +
          ' → ' +
          (raw.new_tier || '?')
      );
      if (raw.reason) lines.push('Reason: ' + raw.reason);
    } else {
      lines.push('State band: ' + (raw.tier || tierFromScore(raw.y) || '—'));
      if (raw._tierChange) {
        lines.push('Tier change: ' + (raw.old_tier || '?') + ' → ' + (raw.new_tier || '?'));
      }
      if (raw.reason) lines.push('Reason: ' + raw.reason);
    }
    return lines;
  }

  /**
   * Chart.js 4.x legend labels.filter receives (legendItem, chartData).
   * chartData is {datasets, labels}, NOT the Chart instance.
   */
  function legendDatasets(dataOrChart) {
    if (!dataOrChart) return [];
    if (Array.isArray(dataOrChart.datasets)) return dataOrChart.datasets;
    if (dataOrChart.data && Array.isArray(dataOrChart.data.datasets)) {
      return dataOrChart.data.datasets;
    }
    return [];
  }

  function legendFilter(item, dataOrChart) {
    var datasets = legendDatasets(dataOrChart);
    if (!item || item.datasetIndex == null || item.datasetIndex < 0) return false;
    var ds = datasets[item.datasetIndex];
    return !!(ds && ds._kind === 'score');
  }

  function chartOptions(xMin, xMax, entrance) {
    return {
      responsive: true,
      maintainAspectRatio: false,
      animation: {
        duration: entrance ? 1800 : 650,
        easing: 'easeInOutQuart',
      },
      animations: progressiveAnimations(!!entrance),
      transitions: {
        active: { animation: { duration: 320, easing: 'easeOutQuart' } },
        resize: { animation: { duration: 0 } },
        show: {
          animations: {
            colors: { type: 'color', from: 'transparent', duration: 700 },
            y: { from: 0.5, duration: 900, easing: 'easeOutQuart' },
          },
        },
        hide: { animations: { colors: { to: 'transparent', duration: 280 } } },
      },
      parsing: false,
      interaction: { mode: 'index', axis: 'x', intersect: false },
      hover: { mode: 'index', intersect: false },
      layout: { padding: { top: 4, right: 10, bottom: 2, left: 2 } },
      scales: {
        x: {
          type: 'linear',
          min: xMin,
          max: xMax,
          ticks: {
            color: '#8892a4',
            maxTicksLimit: 8,
            maxRotation: 0,
            autoSkip: true,
            callback: function (value) {
              var d = new Date(value);
              if (Number.isNaN(d.getTime())) return '';
              return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
            },
          },
          grid: { color: '#2a2d3a' },
          border: { display: false },
          title: { display: false },
        },
        y: {
          min: 0,
          max: 1,
          ticks: {
            color: '#8892a4',
            stepSize: 0.25,
            callback: function (v) { return Number(v).toFixed(2); },
          },
          grid: { color: '#2a2d3a' },
          border: { display: false },
          title: { display: false },
          beginAtZero: true,
        },
      },
      plugins: {
        legend: {
          display: true,
          labels: {
            color: '#8892a4',
            boxWidth: 12,
            boxHeight: 2,
            usePointStyle: false,
            padding: 14,
            filter: legendFilter,
          },
        },
        tooltip: {
          enabled: true,
          backgroundColor: 'rgba(12,16,24,0.94)',
          titleColor: '#e8edf7',
          bodyColor: '#c5cddb',
          borderColor: 'rgba(148,163,184,0.35)',
          borderWidth: 1,
          padding: 10,
          displayColors: true,
          caretPadding: 8,
          animation: { duration: 120 },
          callbacks: {
            title: function (items) {
              if (!items || !items.length) return '';
              var raw = items[0].raw || {};
              var when = new Date(raw.x);
              return Number.isNaN(when.getTime()) ? '' : when.toLocaleString();
            },
            label: function (ctx) {
              var raw = ctx.raw || {};
              if (raw.y == null) return null;
              var line = (ctx.dataset.label || 'Trust') + ': ' + Number(raw.y).toFixed(3);
              if (raw._tierChange) {
                line += '  ·  ' + (raw.old_tier || '?') + ' → ' + (raw.new_tier || '?');
              }
              return line;
            },
          },
        },
      },
    };
  }

  /** Minimum CSS box (px) before Chart.js may construct / resize safely. */
  var MIN_MEASURABLE_PX = 8;

  function boxOf(el) {
    if (!el) return { w: null, h: null, known: false };
    // Non-DOM stubs used in Node unit tests → unknown (allow paint).
    if (typeof el.clientWidth !== 'number' && typeof el.clientHeight !== 'number') {
      return { w: null, h: null, known: false };
    }
    return {
      w: el.clientWidth || 0,
      h: el.clientHeight || 0,
      known: true,
    };
  }

  function isMeasurableBox(box, minPx) {
    minPx = minPx == null ? MIN_MEASURABLE_PX : minPx;
    if (!box || !box.known) return true;
    return box.w >= minPx && box.h >= minPx;
  }

  /**
   * Resolve when el has a non-zero layout box. Uses ResizeObserver + rAF
   * frame checks — never an arbitrary wall-clock setTimeout.
   * @param {Element} el
   * @param {{minSize?:number, signal?:{aborted?:boolean, addEventListener?:Function, removeEventListener?:Function}}} [opts]
   * @returns {Promise<{w:number|null,h:number|null,known:boolean}>}
   */
  function whenContainerMeasurable(el, opts) {
    opts = opts || {};
    var minPx = opts.minSize == null ? MIN_MEASURABLE_PX : opts.minSize;
    var signal = opts.signal;
    return new Promise(function (resolve, reject) {
      var first = boxOf(el);
      if (isMeasurableBox(first, minPx)) {
        resolve(first);
        return;
      }
      var done = false;
      var ro = null;
      var rafId = null;

      function cleanup() {
        if (ro) {
          try { ro.disconnect(); } catch (e) { /* ignore */ }
          ro = null;
        }
        if (rafId != null && typeof cancelAnimationFrame === 'function') {
          cancelAnimationFrame(rafId);
          rafId = null;
        }
        if (signal && typeof signal.removeEventListener === 'function') {
          signal.removeEventListener('abort', onAbort);
        }
      }

      function finish(box) {
        if (done) return;
        done = true;
        cleanup();
        resolve(box);
      }

      function onAbort() {
        if (done) return;
        done = true;
        cleanup();
        reject(new Error('whenContainerMeasurable aborted'));
      }

      function check() {
        if (done) return;
        var b = boxOf(el);
        if (isMeasurableBox(b, minPx)) finish(b);
      }

      if (typeof ResizeObserver !== 'undefined' && el) {
        ro = new ResizeObserver(function () { check(); });
        try { ro.observe(el); } catch (e) { /* ignore */ }
      }

      // Frame-tied poll only while waiting — cancelled on resolve/abort.
      function tick() {
        if (done) return;
        check();
        if (!done && typeof requestAnimationFrame === 'function') {
          rafId = requestAnimationFrame(tick);
        }
      }
      if (typeof requestAnimationFrame === 'function') {
        rafId = requestAnimationFrame(tick);
      } else {
        check();
      }

      if (signal) {
        if (signal.aborted) onAbort();
        else if (typeof signal.addEventListener === 'function') {
          signal.addEventListener('abort', onAbort);
        }
      }
    });
  }

  /**
   * Stable chart host: relative wrap + canvas filling the fixed-height box.
   * Safe to call repeatedly; does not invent chart data.
   */
  function ensureChartHostSizing(wrap, canvas) {
    if (wrap && wrap.style) {
      if (!wrap.style.position) wrap.style.position = 'relative';
      // Fallback only when host CSS omitted a height (keeps Chart.js off 300×150).
      if (typeof wrap.clientHeight === 'number' && wrap.clientHeight < MIN_MEASURABLE_PX) {
        if (!wrap.style.minHeight) wrap.style.minHeight = '380px';
        if (!wrap.style.height) wrap.style.height = 'min(520px, 62vh)';
      }
    }
    if (canvas && canvas.style) {
      canvas.style.display = 'block';
      canvas.style.width = '100%';
      canvas.style.height = '100%';
    }
  }

  /**
   * Phase-1 helper: after showPage/setDashboardMode makes #page-timeline
   * active, wait for a measurable chart wrap then run fn (usually rebuild).
   * Drop-in replacement for double-rAF + setTimeout dances in phase1.html.
   *
   * LEAD MERGE (phase1.html) — replace timeline branches with:
   *   if (name === 'timeline') {
   *     var canvas = document.getElementById('timeline-chart');
   *     if (window.TrustTimeline && TrustTimeline.runAfterTimelineReady) {
   *       TrustTimeline.runAfterTimelineReady(canvas, function () {
   *         return rebuildTimelineChart(true).then(function () {
   *           var ctl = _timelineCtl();
   *           if (ctl) ctl.notifyHostVisible();
   *         });
   *       }).catch(function () {});
   *     } else {
   *       rebuildTimelineChart(true);
   *     }
   *   }
   * Same pattern inside setDashboardMode when pageId === 'timeline'.
   */
  function runAfterTimelineReady(canvasOrWrap, fn) {
    var el = canvasOrWrap;
    if (el && el.tagName && String(el.tagName).toLowerCase() === 'canvas') {
      el = el.parentElement || el;
    }
    return whenContainerMeasurable(el).then(function (box) {
      ensureChartHostSizing(el, canvasOrWrap && canvasOrWrap.tagName ? canvasOrWrap : null);
      if (typeof fn === 'function') return fn(box);
      return box;
    });
  }

  /**
   * Manages a single Chart instance: update-in-place, no duplicate listeners.
   */
  function TrustTimelineController(canvas, ChartCtor) {
    this.canvas = canvas;
    this.Chart = ChartCtor;
    this.chart = null;
    this._resizeObserver = null;
    this._mutObserver = null;
    this._onWinResize = null;
    this._generation = 0;
    this._emptyEl = null;
    this._pulseTimer = null;
    this._pendingPaint = null;
    this._rafLayout = null;
  }

  TrustTimelineController.prototype._startPulse = function () {
    var self = this;
    if (this._pulseTimer) return;
    // Browser-only — keeps Node unit tests from hanging on an open interval.
    if (typeof window === 'undefined' || typeof document === 'undefined') return;
    this._pulseTimer = setInterval(function () {
      if (self.chart && typeof self.chart.draw === 'function') {
        try { self.chart.draw(); } catch (e) { /* ignore */ }
      }
    }, 48);
  };

  TrustTimelineController.prototype._stopPulse = function () {
    if (this._pulseTimer) {
      clearInterval(this._pulseTimer);
      this._pulseTimer = null;
    }
  };

  TrustTimelineController.prototype._ensureEmptyEl = function () {
    var wrap = this.canvas && this.canvas.parentElement;
    if (!wrap) return null;
    if (!this._emptyEl) {
      this._emptyEl = wrap.querySelector ? wrap.querySelector('.timeline-empty') : null;
      if (!this._emptyEl) {
        if (typeof document === 'undefined' || !document.createElement) {
          this._emptyEl = {
            style: {},
            textContent: '',
            className: 'timeline-empty empty',
          };
          if (wrap.appendChild) wrap.appendChild(this._emptyEl);
        } else {
          this._emptyEl = document.createElement('div');
          this._emptyEl.className = 'timeline-empty empty';
          this._emptyEl.style.padding = '40px';
          wrap.appendChild(this._emptyEl);
        }
      }
    }
    return this._emptyEl;
  };

  TrustTimelineController.prototype.showEmpty = function (message) {
    this._pendingPaint = null;
    this.destroyChartOnly();
    var empty = this._ensureEmptyEl();
    if (empty) {
      empty.textContent = message || 'No trust history available.';
      empty.style.display = 'block';
    }
    if (this.canvas) this.canvas.style.display = 'none';
  };

  TrustTimelineController.prototype.destroyChartOnly = function () {
    this._stopPulse();
    if (this.chart) {
      try { this.chart.destroy(); } catch (e) { /* ignore */ }
      this.chart = null;
    }
  };

  TrustTimelineController.prototype.destroy = function () {
    this._generation += 1;
    this._pendingPaint = null;
    if (this._rafLayout != null && typeof cancelAnimationFrame === 'function') {
      cancelAnimationFrame(this._rafLayout);
      this._rafLayout = null;
    }
    this.destroyChartOnly();
    if (this._resizeObserver) {
      try { this._resizeObserver.disconnect(); } catch (e) { /* ignore */ }
      this._resizeObserver = null;
    }
    if (this._mutObserver) {
      try { this._mutObserver.disconnect(); } catch (e) { /* ignore */ }
      this._mutObserver = null;
    }
    if (this._onWinResize && typeof window !== 'undefined') {
      window.removeEventListener('resize', this._onWinResize);
      this._onWinResize = null;
    }
  };

  TrustTimelineController.prototype._wrapEl = function () {
    return this.canvas && this.canvas.parentElement;
  };

  TrustTimelineController.prototype._pageEl = function () {
    var wrap = this._wrapEl();
    if (!wrap) return null;
    if (typeof wrap.closest === 'function') {
      return wrap.closest('.page') || wrap.closest('[id^="page-"]') || null;
    }
    return null;
  };

  TrustTimelineController.prototype._wrapSize = function () {
    return boxOf(this._wrapEl());
  };

  TrustTimelineController.prototype._isHostMeasurable = function () {
    return isMeasurableBox(this._wrapSize(), MIN_MEASURABLE_PX);
  };

  TrustTimelineController.prototype.forceResize = function () {
    if (!this.chart) return false;
    if (!this._isHostMeasurable()) return false;
    try {
      this.chart.resize();
      if (typeof this.chart.draw === 'function') this.chart.draw();
      return true;
    } catch (e) {
      return false;
    }
  };

  /**
   * Call when the timeline page / mode panel becomes visible.
   * Flushes a deferred first paint or resizes an existing chart — no timers.
   */
  TrustTimelineController.prototype.notifyHostVisible = function () {
    var wrap = this._wrapEl();
    ensureChartHostSizing(wrap, this.canvas);
    this._onHostLayout();
    this._schedulePostLayoutResize();
    return this.forceResize();
  };

  TrustTimelineController.prototype._onHostLayout = function () {
    var wrap = this._wrapEl();
    ensureChartHostSizing(wrap, this.canvas);
    if (this._pendingPaint) {
      this._flushPendingPaint();
    } else {
      this.forceResize();
    }
  };

  /**
   * Two animation frames only — layout after .page.active toggles display:none→block.
   * Deliberately no wall-clock setTimeout (enter animations are opacity-only).
   */
  TrustTimelineController.prototype._schedulePostLayoutResize = function () {
    var self = this;
    if (typeof requestAnimationFrame !== 'function') {
      self._onHostLayout();
      return;
    }
    if (this._rafLayout != null && typeof cancelAnimationFrame === 'function') {
      cancelAnimationFrame(this._rafLayout);
    }
    this._rafLayout = requestAnimationFrame(function () {
      self._rafLayout = requestAnimationFrame(function () {
        self._rafLayout = null;
        self._onHostLayout();
      });
    });
  };

  TrustTimelineController.prototype._bindResize = function () {
    var self = this;
    var wrap = this._wrapEl();
    var page = this._pageEl();

    if (!this._resizeObserver && typeof ResizeObserver !== 'undefined' && wrap) {
      this._resizeObserver = new ResizeObserver(function () {
        self._onHostLayout();
      });
      try { this._resizeObserver.observe(wrap); } catch (e) { /* ignore */ }
      // Page goes display:none→block; observing it catches first-visible size.
      if (page && page !== wrap) {
        try { this._resizeObserver.observe(page); } catch (e2) { /* ignore */ }
      }
    } else if (!this._resizeObserver && !this._onWinResize && typeof window !== 'undefined') {
      this._onWinResize = function () {
        self._onHostLayout();
      };
      window.addEventListener('resize', this._onWinResize);
    }

    if (!this._mutObserver && page && typeof MutationObserver !== 'undefined') {
      this._mutObserver = new MutationObserver(function () {
        var active = !page.classList || page.classList.contains('active');
        if (active) self._onHostLayout();
      });
      try {
        this._mutObserver.observe(page, {
          attributes: true,
          attributeFilter: ['class', 'style'],
        });
      } catch (e3) { /* ignore */ }
    }
  };

  TrustTimelineController.prototype._flushPendingPaint = function () {
    if (!this._pendingPaint) return null;
    if (!this._isHostMeasurable()) return null;
    var pending = this._pendingPaint;
    this._pendingPaint = null;
    return this._paint(pending.datasets, pending.xMin, pending.xMax, pending.opts);
  };

  /**
   * @param {object} [opts]
   * @param {boolean} [opts.animate=true]
   * @param {boolean} [opts.entrance=false] — destroy+progressive left→right draw
   * @param {number} [opts.duration]
   */
  TrustTimelineController.prototype.render = function (datasets, xMin, xMax, opts) {
    opts = opts || {};
    var empty = this._ensureEmptyEl();
    if (empty) empty.style.display = 'none';
    ensureChartHostSizing(this._wrapEl(), this.canvas);
    this._bindResize();

    // Stash always so a later visibility/RO event can complete first paint.
    this._pendingPaint = {
      datasets: datasets,
      xMin: xMin,
      xMax: xMax,
      opts: opts,
    };

    if (!this._isHostMeasurable()) {
      // Defer construct — ResizeObserver / MutationObserver / notifyHostVisible flush.
      this._schedulePostLayoutResize();
      return null;
    }
    return this._flushPendingPaint();
  };

  /**
   * Promise form: wait until measurable, then paint. Prefer for first navigation.
   */
  TrustTimelineController.prototype.renderWhenReady = function (datasets, xMin, xMax, opts) {
    var self = this;
    var wrap = this._wrapEl();
    ensureChartHostSizing(wrap, this.canvas);
    this._bindResize();
    this._pendingPaint = {
      datasets: datasets,
      xMin: xMin,
      xMax: xMax,
      opts: opts || {},
    };
    return whenContainerMeasurable(wrap).then(function () {
      return self._flushPendingPaint();
    });
  };

  TrustTimelineController.prototype._paint = function (datasets, xMin, xMax, opts) {
    opts = opts || {};
    var empty = this._ensureEmptyEl();
    if (empty) empty.style.display = 'none';
    ensureChartHostSizing(this._wrapEl(), this.canvas);
    if (this.canvas) this.canvas.style.display = 'block';

    var animate = opts.animate !== false;
    var entrance = !!opts.entrance;
    // Re-create on entrance so progressive draw always replays when opening the page.
    if (entrance && this.chart) {
      this.destroyChartOnly();
    }

    if (this.chart) {
      this.chart.data.datasets = datasets;
      this.chart.options.scales.x.min = xMin;
      this.chart.options.scales.x.max = xMax;
      this.chart.options.animations = progressiveAnimations(false);
      if (this.chart.options.animation) {
        this.chart.options.animation.duration = animate ? (opts.duration || 650) : 0;
        this.chart.options.animation.easing = 'easeInOutQuart';
      }
      this.chart.update(animate ? undefined : 'none');
      this._startPulse();
      this._schedulePostLayoutResize();
      return this.chart;
    }

    var options = chartOptions(xMin, xMax, entrance && animate);
    if (!animate) {
      options.animation = { duration: 0 };
      options.animations = false;
    } else if (opts.duration != null) {
      options.animation.duration = opts.duration;
    }
    // Explicit responsive contract — parent box is the size authority.
    options.responsive = true;
    options.maintainAspectRatio = false;
    this.chart = new this.Chart(this.canvas, {
      type: 'line',
      data: { datasets: datasets },
      options: options,
      plugins: [trustBandsPlugin, crosshairPlugin, tierPulsePlugin],
    });
    this._startPulse();
    this._schedulePostLayoutResize();
    return this.chart;
  };

  TrustTimelineController.prototype.nextGeneration = function () {
    this._generation += 1;
    return this._generation;
  };

  TrustTimelineController.prototype.isCurrent = function (gen) {
    return gen === this._generation;
  };

  return {
    GAP_MS: GAP_MS,
    MAX_POINTS: MAX_POINTS,
    MIN_MEASURABLE_PX: MIN_MEASURABLE_PX,
    TIER_COLORS: TIER_COLORS,
    parseTsMs: parseTsMs,
    tierFromScore: tierFromScore,
    normalizeHistoryPoints: normalizeHistoryPoints,
    normalizeAnomalyPoints: normalizeAnomalyPoints,
    withGapBreaks: withGapBreaks,
    normalizeTransitions: normalizeTransitions,
    annotateTransitions: annotateTransitions,
    domainFromPoints: domainFromPoints,
    pointColors: pointColors,
    buildDeviceDataset: buildDeviceDataset,
    buildAnomalyDataset: buildAnomalyDataset,
    buildTransitionDataset: buildTransitionDataset,
    buildThresholdDatasets: buildThresholdDatasets,
    formatTooltipLines: formatTooltipLines,
    legendDatasets: legendDatasets,
    legendFilter: legendFilter,
    chartOptions: chartOptions,
    progressiveAnimations: progressiveAnimations,
    boxOf: boxOf,
    isMeasurableBox: isMeasurableBox,
    whenContainerMeasurable: whenContainerMeasurable,
    ensureChartHostSizing: ensureChartHostSizing,
    runAfterTimelineReady: runAfterTimelineReady,
    TrustTimelineController: TrustTimelineController,
  };
});
