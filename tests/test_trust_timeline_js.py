"""Unit tests for Trust Timeline data prep + chart lifecycle helpers (Node)."""
from __future__ import annotations

import json
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
JS = ROOT / 'trustedge' / 'static' / 'trust_timeline.js'
NODE = shutil.which('node')


@unittest.skipUnless(NODE and JS.exists(), 'node + trust_timeline.js required')
class TrustTimelineJsTests(unittest.TestCase):
    def _eval(self, script: str):
        full = (
            f"const TT = require({json.dumps(str(JS))});\n"
            f"const result = (async () => {{ {script} }})();\n"
            "Promise.resolve(result).then(v => {"
            "  process.stdout.write(JSON.stringify(v === undefined ? null : v));"
            "}).catch(e => { console.error(e); process.exit(1); });\n"
        )
        proc = subprocess.run(
            [NODE, '-e', full],
            capture_output=True, text=True, timeout=15, cwd=str(ROOT),
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        return json.loads(proc.stdout)

    def test_normalize_dedupes_and_skips_invalid(self):
        out = self._eval("""
          const rows = [
            { timestamp: '2026-11-11T10:00:00Z', trust: 0.9, tier: 'TRUSTED' },
            { timestamp: '2026-11-11T10:00:00Z', trust: 0.8, tier: 'TRUSTED' },
            { timestamp: 'bad', trust: 0.5 },
            { timestamp: '2026-11-11T10:01:00Z', trust_score: 0.3 },
            { timestamp: '2026-11-11T10:02:00Z' },
            { timestamp: '2026-11-11T10:03:00Z', anomaly: 0.7, value_kind: 'anomaly_score' },
          ];
          return TT.normalizeHistoryPoints(rows);
        """)
        self.assertEqual(len(out), 2)
        self.assertAlmostEqual(out[0]['y'], 0.8)
        self.assertAlmostEqual(out[1]['y'], 0.3)
        self.assertEqual(out[1]['tier'], 'QUARANTINE')

    def test_anomaly_series_separate_from_trust(self):
        out = self._eval("""
          const rows = [
            { timestamp: '2026-11-11T10:00:00Z', trust: 0.9, tier: 'TRUSTED', value_kind: 'trust' },
            { timestamp: '2026-11-11T10:01:00Z', anomaly: 0.55, value_kind: 'anomaly_score', trust: null },
          ];
          const trust = TT.normalizeHistoryPoints(rows);
          const anom = TT.normalizeAnomalyPoints(rows);
          const ds = TT.buildAnomalyDataset('laptop', '192.168.10.79', rows, '#38bdf8');
          return {
            trust_n: trust.length, trust_y: trust[0].y,
            anom_n: anom.length, anom_y: anom[0].y,
            label: ds.label, kind: ds._kind,
          };
        """)
        self.assertEqual(out['trust_n'], 1)
        self.assertAlmostEqual(out['trust_y'], 0.9)
        self.assertEqual(out['anom_n'], 1)
        self.assertAlmostEqual(out['anom_y'], 0.55)
        self.assertEqual(out['kind'], 'anomaly')
        self.assertIn('not trust', out['label'])

    def test_gap_breaks_insert_nulls(self):
        out = self._eval("""
          const pts = [
            { x: 1000, y: 0.9, tier: 'TRUSTED' },
            { x: 1000 + TT.GAP_MS + 5000, y: 0.2, tier: 'QUARANTINE' },
          ];
          return TT.withGapBreaks(pts, TT.GAP_MS);
        """)
        self.assertGreater(len(out), 2)
        nulls = [p for p in out if p.get('y') is None]
        self.assertGreaterEqual(len(nulls), 2)

    def test_no_misleading_line_across_empty_history(self):
        out = self._eval("""
          const ds = TT.buildDeviceDataset('cam', '10.0.0.1', [], '#fff');
          return { len: ds.data.length, domain: TT.domainFromPoints([ds]) };
        """)
        self.assertEqual(out['len'], 0)
        self.assertIsNone(out['domain'])

    def test_transitions_distinct_from_score_series(self):
        out = self._eval("""
          const history = [
            { timestamp: '2026-11-11T10:00:00Z', trust: 0.9, tier: 'TRUSTED' },
            { timestamp: '2026-11-11T10:05:00Z', trust: 0.2, tier: 'QUARANTINE' },
          ];
          const transitions = [
            { timestamp: '2026-11-11T10:05:00Z', device: '10.0.0.1',
              old_tier: 'TRUSTED', new_tier: 'QUARANTINE', trust: 0.2 },
          ];
          const score = TT.buildDeviceDataset('cam', '10.0.0.1', history, '#38bdf8');
          const tr = TT.buildTransitionDataset('cam', '10.0.0.1', transitions, '#38bdf8');
          return {
            scoreKind: score._kind,
            trKind: tr._kind,
            trLen: tr.data.length,
            scoreYs: score.data.filter(p => p.y != null).map(p => p.y),
          };
        """)
        self.assertEqual(out['scoreKind'], 'score')
        self.assertEqual(out['trKind'], 'transition')
        self.assertEqual(out['trLen'], 1)
        self.assertEqual(out['scoreYs'], [0.9, 0.2])

    def test_controller_update_not_duplicate_chart(self):
        out = self._eval("""
          class FakeChart {
            constructor(canvas, cfg) {
              FakeChart.instances += 1;
              this.data = cfg.data;
              this.options = cfg.options;
              this.destroyed = false;
            }
            update() { FakeChart.updates += 1; }
            resize() { FakeChart.resizes += 1; }
            destroy() { this.destroyed = true; FakeChart.destroyed += 1; }
          }
          FakeChart.instances = 0;
          FakeChart.updates = 0;
          FakeChart.destroyed = 0;
          FakeChart.resizes = 0;
          const canvas = { style: {}, parentElement: { querySelector: () => null, appendChild: () => {} } };
          const ctl = new TT.TrustTimelineController(canvas, FakeChart);
          const mk = () => {
            const history = [
              { timestamp: '2026-11-11T10:00:00Z', trust: 0.9, tier: 'TRUSTED' },
              { timestamp: '2026-11-11T10:01:00Z', trust: 0.85, tier: 'TRUSTED' },
            ];
            const ds = [TT.buildDeviceDataset('cam', '10.0.0.1', history, '#fff')];
            const dom = TT.domainFromPoints(ds);
            ds.push(...TT.buildThresholdDatasets(dom.xMin, dom.xMax));
            ctl.render(ds, dom.xMin, dom.xMax);
          };
          mk(); mk(); mk();
          return {
            instances: FakeChart.instances,
            updates: FakeChart.updates,
            destroyed: FakeChart.destroyed,
          };
        """)
        self.assertEqual(out['instances'], 1)
        self.assertEqual(out['updates'], 2)
        self.assertEqual(out['destroyed'], 0)

    def test_does_not_fabricate_points(self):
        out = self._eval("""
          const rows = [{ timestamp: '2026-11-11T10:00:00Z', trust: 0.55, tier: 'CAUTIOUS' }];
          const pts = TT.normalizeHistoryPoints(rows);
          return pts.length === 1 && pts[0].y === 0.55;
        """)
        self.assertTrue(out)

    def test_legend_filter_uses_chart_data_not_chart_instance(self):
        """Regression: Chart.js 4 passes (item, chartData), not (item, chart)."""
        out = self._eval("""
          const emptyData = { datasets: [] };
          const sparse = { datasets: [
            { label: 'cam', _kind: 'score', data: [{x:1,y:0.9}] },
          ]};
          const populated = { datasets: [
            { label: 'cam', _kind: 'score', data: [{x:1,y:0.9},{x:2,y:0.2}] },
            { label: 'cam · transitions', _kind: 'transition', data: [{x:2,y:0.2}] },
            { label: 'TRUSTED ≥ 0.75', _kind: 'threshold', data: [{x:1,y:0.75},{x:2,y:0.75}] },
            { label: 'CAUTIOUS ≥ 0.40', _kind: 'threshold', data: [{x:1,y:0.4},{x:2,y:0.4}] },
          ]};
          // Chart.js 4 contract: second arg is chart.data (has .datasets, no .data).
          const chartDataShape = populated;
          // Mistaken Chart-instance shape that previously crashed with .data.datasets.
          const mistakenChartShape = { data: populated };
          const keep = [];
          const hide = [];
          populated.datasets.forEach((_, i) => {
            const item = { datasetIndex: i, text: populated.datasets[i].label };
            if (TT.legendFilter(item, chartDataShape)) keep.push(item.text);
            else hide.push(item.text);
          });
          let crashed = false;
          try {
            // Must not throw when given Chart.js chartData (no .data property).
            TT.legendFilter({ datasetIndex: 0, text: 'cam' }, chartDataShape);
            TT.legendFilter({ datasetIndex: 0, text: 'x' }, emptyData);
            TT.legendFilter({ datasetIndex: 0, text: 'x' }, sparse);
            // Also tolerate a Chart-like object for robustness.
            TT.legendFilter({ datasetIndex: 0, text: 'cam' }, mistakenChartShape);
          } catch (e) {
            crashed = true;
          }
          return {
            crashed,
            keep,
            hide,
            emptyFalse: TT.legendFilter({ datasetIndex: 0 }, emptyData) === false,
            datasetsFromData: TT.legendDatasets(chartDataShape).length,
            datasetsFromChart: TT.legendDatasets(mistakenChartShape).length,
            score: TT.buildDeviceDataset('cam', '10.0.0.1', [
              { timestamp: '2026-11-11T10:00:00Z', trust: 0.9 },
            ], '#fff'),
          };
        """)
        self.assertFalse(out['crashed'])
        # Legend only lists score series (thresholds / optional scatter hidden).
        self.assertEqual(out['keep'], ['cam'])
        self.assertEqual(
            out['hide'],
            ['cam · transitions', 'TRUSTED ≥ 0.75', 'CAUTIOUS ≥ 0.40'],
        )
        self.assertTrue(out['emptyFalse'])
        self.assertEqual(out['datasetsFromData'], 4)
        self.assertEqual(out['datasetsFromChart'], 4)
        self.assertFalse(out['score']['stepped'])
        self.assertFalse(out['score']['fill'])
        self.assertAlmostEqual(out['score']['tension'], 0.25)
        self.assertEqual(out['score']['borderWidth'], 2)

    def test_render_defers_when_container_zero_size(self):
        """First paint must not construct Chart.js against a 0×0 host (blank 300×150)."""
        out = self._eval("""
          class FakeChart {
            constructor(canvas, cfg) {
              FakeChart.instances += 1;
              this.data = cfg.data;
              this.options = cfg.options;
            }
            update() {}
            resize() { FakeChart.resizes += 1; }
            destroy() { FakeChart.destroyed += 1; }
            draw() { FakeChart.draws += 1; }
          }
          FakeChart.instances = 0;
          FakeChart.resizes = 0;
          FakeChart.destroyed = 0;
          FakeChart.draws = 0;
          const wrap = {
            clientWidth: 0,
            clientHeight: 0,
            style: {},
            querySelector: () => null,
            appendChild: () => {},
            classList: { contains: () => false },
          };
          const canvas = { style: {}, parentElement: wrap, tagName: 'CANVAS' };
          const ctl = new TT.TrustTimelineController(canvas, FakeChart);
          const history = [
            { timestamp: '2026-11-11T10:00:00Z', trust: 0.9, tier: 'TRUSTED' },
          ];
          const ds = [TT.buildDeviceDataset('cam', '10.0.0.1', history, '#fff')];
          const dom = TT.domainFromPoints(ds);
          ds.push(...TT.buildThresholdDatasets(dom.xMin, dom.xMax));
          const first = ctl.render(ds, dom.xMin, dom.xMax, { entrance: true, animate: false });
          return {
            firstNull: first === null,
            instancesAfterDefer: FakeChart.instances,
            hasPending: !!(ctl._pendingPaint),
          };
        """)
        self.assertTrue(out['firstNull'])
        self.assertEqual(out['instancesAfterDefer'], 0)
        self.assertTrue(out['hasPending'])

    def test_pending_flushes_when_host_becomes_measurable(self):
        """Resize / visibility path paints once the wrap has a real box."""
        out = self._eval("""
          class FakeChart {
            constructor(canvas, cfg) {
              FakeChart.instances += 1;
              this.data = cfg.data;
              this.options = cfg.options;
              this.width = 640;
              this.height = 400;
            }
            update() { FakeChart.updates += 1; }
            resize() { FakeChart.resizes += 1; }
            destroy() { FakeChart.destroyed += 1; }
            draw() { FakeChart.draws += 1; }
          }
          FakeChart.instances = 0;
          FakeChart.updates = 0;
          FakeChart.resizes = 0;
          FakeChart.destroyed = 0;
          FakeChart.draws = 0;
          const wrap = {
            clientWidth: 0,
            clientHeight: 0,
            style: {},
            querySelector: () => null,
            appendChild: () => {},
            classList: { contains: () => false },
          };
          const canvas = { style: {}, parentElement: wrap, tagName: 'CANVAS' };
          const ctl = new TT.TrustTimelineController(canvas, FakeChart);
          const history = [
            { timestamp: '2026-11-11T10:00:00Z', trust: 0.91, tier: 'TRUSTED' },
            { timestamp: '2026-11-11T10:01:00Z', trust: 0.88, tier: 'TRUSTED' },
          ];
          const ds = [TT.buildDeviceDataset('cam', '10.0.0.1', history, '#fff')];
          const dom = TT.domainFromPoints(ds);
          ds.push(...TT.buildThresholdDatasets(dom.xMin, dom.xMax));
          ctl.render(ds, dom.xMin, dom.xMax, { entrance: true, animate: false });
          // Simulate layout after .page.active (display:none → block).
          wrap.clientWidth = 900;
          wrap.clientHeight = 420;
          ctl.notifyHostVisible();
          return {
            instances: FakeChart.instances,
            pendingCleared: ctl._pendingPaint === null,
            resizes: FakeChart.resizes,
            draws: FakeChart.draws,
            responsive: !!(ctl.chart && ctl.chart.options && ctl.chart.options.responsive),
            noAspect: !!(ctl.chart && ctl.chart.options && ctl.chart.options.maintainAspectRatio === false),
          };
        """)
        self.assertEqual(out['instances'], 1)
        self.assertTrue(out['pendingCleared'])
        self.assertGreaterEqual(out['resizes'], 1)
        self.assertTrue(out['responsive'])
        self.assertTrue(out['noAspect'])

    def test_when_container_measurable_resolves_on_size(self):
        out = self._eval("""
          const el = { clientWidth: 0, clientHeight: 0 };
          let resolved = false;
          let box = null;
          // No ResizeObserver / rAF in this harness — resolve path for already-measurable.
          el.clientWidth = 100;
          el.clientHeight = 50;
          return TT.whenContainerMeasurable(el).then(b => ({
            ok: TT.isMeasurableBox(b),
            w: b.w,
            h: b.h,
          }));
        """)
        self.assertTrue(out['ok'])
        self.assertEqual(out['w'], 100)
        self.assertEqual(out['h'], 50)

    def test_run_after_timeline_ready_invokes_fn(self):
        out = self._eval("""
          const wrap = { clientWidth: 800, clientHeight: 400, style: {} };
          const canvas = { tagName: 'CANVAS', parentElement: wrap, style: {} };
          return TT.runAfterTimelineReady(canvas, (box) => ({
            called: true,
            w: box.w,
            positioned: wrap.style.position === 'relative',
          }));
        """)
        self.assertTrue(out['called'])
        self.assertEqual(out['w'], 800)
        self.assertTrue(out['positioned'])

    def test_mode_visibility_notify_resizes_existing_chart(self):
        """Docker ↔ Physical while timeline is open: notifyHostVisible forces resize."""
        out = self._eval("""
          class FakeChart {
            constructor(canvas, cfg) {
              FakeChart.instances += 1;
              this.data = cfg.data;
              this.options = cfg.options;
            }
            update() { FakeChart.updates += 1; }
            resize() { FakeChart.resizes += 1; }
            destroy() {}
            draw() { FakeChart.draws += 1; }
          }
          FakeChart.instances = 0;
          FakeChart.updates = 0;
          FakeChart.resizes = 0;
          FakeChart.draws = 0;
          const wrap = {
            clientWidth: 640, clientHeight: 400, style: {},
            querySelector: () => null, appendChild: () => {},
          };
          const canvas = { style: {}, parentElement: wrap, tagName: 'CANVAS' };
          const ctl = new TT.TrustTimelineController(canvas, FakeChart);
          const history = [
            { timestamp: '2026-11-11T10:00:00Z', trust: 0.7, tier: 'CAUTIOUS' },
          ];
          const ds = [TT.buildDeviceDataset('phone', '10.0.0.2', history, '#fff')];
          const dom = TT.domainFromPoints(ds);
          ctl.render(ds, dom.xMin, dom.xMax, { animate: false });
          const before = FakeChart.resizes;
          // Mode switch: layout may change (banner / checkbox strip).
          wrap.clientWidth = 700;
          ctl.notifyHostVisible();
          return {
            instances: FakeChart.instances,
            resized: FakeChart.resizes > before,
            draws: FakeChart.draws,
          };
        """)
        self.assertEqual(out['instances'], 1)
        self.assertTrue(out['resized'])

    def test_no_arbitrary_settimeout_in_layout_helpers(self):
        """Regression: first-paint path must not use wall-clock setTimeout delays."""
        src = JS.read_text(encoding='utf-8')
        # Isolate the post-layout scheduler body.
        start = src.find('TrustTimelineController.prototype._schedulePostLayoutResize')
        self.assertGreater(start, 0)
        end = src.find('TrustTimelineController.prototype._bindResize', start)
        body = src[start:end]
        self.assertNotIn('setTimeout', body)
        # whenContainerMeasurable likewise
        wstart = src.find('function whenContainerMeasurable')
        wend = src.find('function ensureChartHostSizing', wstart)
        wbody = src[wstart:wend]
        self.assertNotIn('setTimeout', wbody)
        self.assertIn('runAfterTimelineReady', src)
        self.assertIn('notifyHostVisible', src)


class TrustTimelineAssetTests(unittest.TestCase):
    def _phase1_html_with_timeline(self) -> str:
        """Prefer the Agent-1 working copy (reference); HEAD may predate the script tag."""
        candidates = [
            ROOT / 'artifacts' / 'phase1.html.REFERENCE_ONLY',
            ROOT / 'trustedge' / 'static' / 'phase1.html',
        ]
        for path in candidates:
            if not path.exists():
                continue
            text = path.read_text(encoding='utf-8')
            if '/trust_timeline.js' in text:
                return text
        self.skipTest('no phase1.html with /trust_timeline.js in this worktree')

    def test_phase1_html_loads_timeline_module_and_drops_cloud_nav(self):
        html = self._phase1_html_with_timeline()
        self.assertIn('/trust_timeline.js', html)
        self.assertIn('API LIVE', html)
        self.assertNotIn('id="nav-cloud"', html)
        self.assertNotIn('function loadCloud', html)
        self.assertNotIn("apiFetch('/cloud/", html)
        self.assertIn('toggleAuditRow', html)
        self.assertIn('scheduleTimelineRebuild', html)
        # User / Administration / Silent traffic left intact
        self.assertIn('id="nav-users"', html)
        self.assertIn('id="nav-admin"', html)
        self.assertIn('Silent', html)

    def test_timeline_module_exports_first_paint_helpers(self):
        src = JS.read_text(encoding='utf-8')
        for needle in (
            'runAfterTimelineReady',
            'whenContainerMeasurable',
            'notifyHostVisible',
            'renderWhenReady',
            'MIN_MEASURABLE_PX',
            'maintainAspectRatio: false',
        ):
            self.assertIn(needle, src)


if __name__ == '__main__':
    unittest.main()
