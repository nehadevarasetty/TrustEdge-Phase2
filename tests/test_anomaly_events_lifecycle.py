"""Regression tests for anomaly-events fetch generation lifecycle (mode races).

Covers the Pi-reproduced sticky "Loading anomaly events..." bug:
superseded fetchAnomalyEvents() early-returns without a finally that only
the active generation may use to clear loading / apply results.

Contract checks bind to phase1.html; race scenarios run under Node against a
harness that mirrors the fixed generation-gated try/catch/finally lifecycle.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HTML = ROOT / 'trustedge' / 'static' / 'phase1.html'
NODE = shutil.which('node')

# Faithful mirror of the fixed fetchAnomalyEvents lifecycle (generation gate +
# finally). Controllable apiFetch via deferred promises for race ordering.
LIFECYCLE_HARNESS = r"""
function deferred() {
  let resolve, reject;
  const promise = new Promise((res, rej) => { resolve = res; reject = rej; });
  return { promise, resolve, reject };
}

function createLifecycle() {
  const state = {
    _anomalyFetchGen: 0,
    _anomalyLoading: false,
    _anomalyFetchContext: null,
    _anomalyFetchError: null,
    anomalyData: [],
    dashboardMode: 'docker_simulation',
    hint: '',
    renders: [],
    uiText: '',
  };

  const pendingByGen = new Map();

  function renderEvents() {
    let text;
    if (state._anomalyLoading) text = 'Loading anomaly events...';
    else if (state._anomalyFetchError) {
      const e = state._anomalyFetchError;
      if (e.auth || e.status === 401) text = 'Session expired';
      else if (e.name === 'AbortError') text = 'Request cancelled';
      else text = 'Failed to load anomaly events';
    } else if (!state.anomalyData.length) text = 'No anomaly events.';
    else text = 'DATA:' + state.anomalyData.map(e => e.id || e.device).join(',');
    state.uiText = text;
    state.renders.push({
      gen: state._anomalyFetchGen,
      loading: state._anomalyLoading,
      mode: state.dashboardMode,
      error: state._anomalyFetchError ? (state._anomalyFetchError.name || 'Error') : null,
      n: state.anomalyData.length,
      hint: state.hint,
      uiText: text,
      ids: state.anomalyData.map(e => e.id || e.device),
    });
  }

  function ingest(rows, mode) {
    const out = [];
    for (const e of (Array.isArray(rows) ? rows : [])) {
      if (!e || typeof e !== 'object') continue;
      const ctx = e.observation_context || mode;
      if (ctx && ctx !== mode) continue;
      out.push(e);
    }
    return out;
  }

  async function apiFetch(path) {
    const gen = state._anomalyFetchGen;
    const d = deferred();
    pendingByGen.set(gen, { path, ...d });
    return d.promise;
  }

  async function fetchAnomalyEvents() {
    const gen = ++state._anomalyFetchGen;
    const mode = state.dashboardMode;
    state._anomalyFetchContext = mode;
    state._anomalyLoading = true;
    state._anomalyFetchError = null;
    state.anomalyData = [];
    state.hint = '';
    renderEvents();

    let payload = null;
    let fetchError = null;
    try {
      payload = await apiFetch(
        '/events/anomalies?n=200&observation_context=' + encodeURIComponent(mode));
    } catch (e) {
      fetchError = e;
    } finally {
      // Superseded: never clear loading or overwrite newer results.
      if (gen !== state._anomalyFetchGen) return;

      state._anomalyLoading = false;

      if (mode !== state.dashboardMode) {
        state.anomalyData = [];
        state._anomalyFetchError = null;
        state.hint = '';
        renderEvents();
        return;
      }

      if (fetchError) {
        state.anomalyData = [];
        state._anomalyFetchError = fetchError;
        state.hint = '';
        renderEvents();
        return;
      }

      state._anomalyFetchError = null;
      if (payload && payload.status === 'ok') {
        state.anomalyData = ingest(payload.data, mode);
        state.hint = state.anomalyData.length
          ? ('Showing ' + state.anomalyData.length + ' eligible event(s).')
          : '';
      } else {
        state.anomalyData = [];
        state.hint = '';
      }
      renderEvents();
    }
  }

  function setMode(mode) {
    if (state.dashboardMode === mode) return;
    state.dashboardMode = mode;
    state.anomalyData = [];
    state._anomalyFetchError = null;
    state._anomalyLoading = true;
    state.hint = '';
    renderEvents();
    return fetchAnomalyEvents();
  }

  function resolveGen(gen, payload) {
    const p = pendingByGen.get(gen);
    if (!p) throw new Error('no pending gen ' + gen);
    p.resolve(payload);
  }

  function rejectGen(gen, err) {
    const p = pendingByGen.get(gen);
    if (!p) throw new Error('no pending gen ' + gen);
    p.reject(err);
  }

  function snapshot() {
    return {
      gen: state._anomalyFetchGen,
      loading: state._anomalyLoading,
      mode: state.dashboardMode,
      context: state._anomalyFetchContext,
      error: state._anomalyFetchError
        ? { name: state._anomalyFetchError.name, auth: !!state._anomalyFetchError.auth,
            status: state._anomalyFetchError.status || null,
            message: state._anomalyFetchError.message || null }
        : null,
      n: state.anomalyData.length,
      ids: state.anomalyData.map(e => e.id || e.device),
      hint: state.hint,
      uiText: state.uiText,
      contexts: state.anomalyData.map(e => e.observation_context || null),
    };
  }

  return { state, fetchAnomalyEvents, setMode, resolveGen, rejectGen, snapshot, pendingByGen };
}

async function runScenario(name) {
  const L = createLifecycle();
  const MODE_P = 'physical_observation';
  const MODE_D = 'docker_simulation';

  if (name === 'a_then_b_a_resolves_after_b_success') {
    L.state.dashboardMode = MODE_P;
    const pA = L.fetchAnomalyEvents(); // gen 1
    await Promise.resolve();
    const pB = L.setMode(MODE_D); // gen 2
    await Promise.resolve();
    // A resolves AFTER B started — must not overwrite B or clear B's loading.
    L.resolveGen(1, {
      status: 'ok',
      data: [{ id: 'phys-A', device: '192.168.10.40', observation_context: MODE_P }],
    });
    await pA;
    const mid = L.snapshot();
    L.resolveGen(2, {
      status: 'ok',
      data: [{ id: 'dock-B', device: '172.20.0.10', observation_context: MODE_D }],
    });
    await pB;
    return { mid, final: L.snapshot() };
  }

  if (name === 'a_then_b_a_resolves_after_b_failure') {
    L.state.dashboardMode = MODE_P;
    const pA = L.fetchAnomalyEvents();
    await Promise.resolve();
    const pB = L.setMode(MODE_D);
    await Promise.resolve();
    L.resolveGen(1, {
      status: 'ok',
      data: [{ id: 'phys-A', observation_context: MODE_P }],
    });
    await pA;
    const mid = L.snapshot();
    const err = new Error('upstream 503');
    err.status = 503;
    L.rejectGen(2, err);
    await pB;
    return { mid, final: L.snapshot() };
  }

  if (name === 'a_aborted_after_b_started') {
    L.state.dashboardMode = MODE_P;
    const pA = L.fetchAnomalyEvents();
    await Promise.resolve();
    const pB = L.setMode(MODE_D);
    await Promise.resolve();
    const abortErr = new Error('Aborted');
    abortErr.name = 'AbortError';
    L.rejectGen(1, abortErr);
    await pA;
    const mid = L.snapshot();
    L.resolveGen(2, {
      status: 'ok',
      data: [{ id: 'dock-B', observation_context: MODE_D }],
    });
    await pB;
    return { mid, final: L.snapshot() };
  }

  if (name === 'repeated_mode_switches') {
    L.state.dashboardMode = MODE_P;
    const p1 = L.fetchAnomalyEvents(); // gen1
    await Promise.resolve();
    const p2 = L.setMode(MODE_D); // gen2
    await Promise.resolve();
    const p3 = L.setMode(MODE_P); // gen3
    await Promise.resolve();
    const p4 = L.setMode(MODE_D); // gen4 active
    await Promise.resolve();
    L.resolveGen(1, { status: 'ok', data: [{ id: 'g1', observation_context: MODE_P }] });
    L.resolveGen(2, { status: 'ok', data: [{ id: 'g2', observation_context: MODE_D }] });
    L.resolveGen(3, { status: 'ok', data: [{ id: 'g3', observation_context: MODE_P }] });
    await Promise.allSettled([p1, p2, p3]);
    const mid = L.snapshot();
    L.resolveGen(4, {
      status: 'ok',
      data: [
        { id: 'final-d', device: '172.20.0.11', observation_context: MODE_D },
        { id: 'leak-p', device: '192.168.10.40', observation_context: MODE_P },
      ],
    });
    await p4;
    return { mid, final: L.snapshot() };
  }

  if (name === 'both_modes_empty_or_data') {
    L.state.dashboardMode = MODE_P;
    const pA = L.fetchAnomalyEvents();
    await Promise.resolve();
    L.resolveGen(1, { status: 'ok', data: [] });
    await pA;
    const physicalEmpty = L.snapshot();
    const pB = L.setMode(MODE_D);
    await Promise.resolve();
    L.resolveGen(2, {
      status: 'ok',
      data: [{ id: 'dock-1', observation_context: MODE_D }],
    });
    await pB;
    const dockerData = L.snapshot();
    const pC = L.setMode(MODE_P);
    await Promise.resolve();
    L.resolveGen(3, {
      status: 'ok',
      data: [{ id: 'phys-1', observation_context: MODE_P }],
    });
    await pC;
    return { physicalEmpty, dockerData, physicalData: L.snapshot() };
  }

  if (name === 'auth_expiration_clears_loading') {
    L.state.dashboardMode = MODE_P;
    const pA = L.fetchAnomalyEvents();
    await Promise.resolve();
    const err = new Error('Unauthorized');
    err.status = 401;
    err.auth = true;
    L.rejectGen(1, err);
    await pA;
    return { final: L.snapshot() };
  }

  throw new Error('unknown scenario ' + name);
}
"""


@unittest.skipUnless(NODE and HTML.exists(), 'node + phase1.html required')
class AnomalyEventsLifecycleRaceTests(unittest.TestCase):
    def _run(self, scenario: str):
        script = (
            LIFECYCLE_HARNESS
            + f"\nrunScenario({json.dumps(scenario)}).then(v => {{"
            "  process.stdout.write(JSON.stringify(v));"
            "}).catch(e => { console.error(e); process.exit(1); });\n"
        )
        proc = subprocess.run(
            [NODE, '-e', script],
            capture_output=True, text=True, timeout=15, cwd=str(ROOT),
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        return json.loads(proc.stdout)

    def test_physical_a_then_docker_b_a_cannot_overwrite_b_clears_loading(self):
        out = self._run('a_then_b_a_resolves_after_b_success')
        mid, final = out['mid'], out['final']
        # After stale A resolves, B still owns loading — A did not clear it
        # incorrectly to false with A's data, and did not apply phys rows.
        self.assertEqual(mid['mode'], 'docker_simulation')
        self.assertTrue(mid['loading'])
        self.assertEqual(mid['n'], 0)
        self.assertNotIn('phys-A', mid['ids'])
        self.assertIn('Loading', mid['uiText'])
        # B success clears loading and shows docker-only data.
        self.assertFalse(final['loading'])
        self.assertEqual(final['ids'], ['dock-B'])
        self.assertFalse(final['error'])
        self.assertIn('DATA:', final['uiText'])

    def test_stale_a_cannot_clobber_b_failure_error_state(self):
        out = self._run('a_then_b_a_resolves_after_b_failure')
        mid, final = out['mid'], out['final']
        self.assertTrue(mid['loading'])
        self.assertEqual(mid['n'], 0)
        self.assertFalse(final['loading'])
        self.assertIsNotNone(final['error'])
        self.assertEqual(final['n'], 0)
        self.assertIn('Failed', final['uiText'])

    def test_aborted_a_does_not_clear_b_loading_or_results(self):
        out = self._run('a_aborted_after_b_started')
        mid, final = out['mid'], out['final']
        self.assertTrue(mid['loading'])
        self.assertIsNone(mid['error'])  # abort belonged to superseded gen
        self.assertFalse(final['loading'])
        self.assertEqual(final['ids'], ['dock-B'])
        self.assertIsNone(final['error'])

    def test_repeated_mode_switches_only_last_gen_wins(self):
        out = self._run('repeated_mode_switches')
        mid, final = out['mid'], out['final']
        self.assertEqual(mid['gen'], 4)
        self.assertTrue(mid['loading'])
        self.assertEqual(mid['n'], 0)
        self.assertFalse(final['loading'])
        self.assertEqual(final['mode'], 'docker_simulation')
        self.assertEqual(final['ids'], ['final-d'])  # physical leak filtered
        self.assertNotIn('g1', final['ids'])
        self.assertNotIn('g3', final['ids'])

    def test_both_modes_show_data_or_accurate_empty(self):
        out = self._run('both_modes_empty_or_data')
        pe = out['physicalEmpty']
        self.assertFalse(pe['loading'])
        self.assertEqual(pe['uiText'], 'No anomaly events.')
        self.assertEqual(pe['hint'], '')
        dd = out['dockerData']
        self.assertFalse(dd['loading'])
        self.assertEqual(dd['ids'], ['dock-1'])
        pd = out['physicalData']
        self.assertFalse(pd['loading'])
        self.assertEqual(pd['ids'], ['phys-1'])
        self.assertEqual(pd['mode'], 'physical_observation')

    def test_auth_expiration_clears_loading_shows_error(self):
        out = self._run('auth_expiration_clears_loading')
        final = out['final']
        self.assertFalse(final['loading'])
        self.assertTrue(final['error']['auth'])
        self.assertIn('Session expired', final['uiText'])


class AnomalyEventsLifecycleHtmlContractTests(unittest.TestCase):
    """Bind harness guarantees to the real phase1.html implementation."""

    @classmethod
    def setUpClass(cls):
        cls.html = HTML.read_text(encoding='utf-8')

    def _fetch_fn_body(self) -> str:
        m = re.search(
            r'async function fetchAnomalyEvents\(\)\s*\{',
            self.html,
        )
        self.assertIsNotNone(m, 'fetchAnomalyEvents missing')
        start = m.end() - 1  # at '{'
        depth = 0
        for i, ch in enumerate(self.html[start:], start=start):
            if ch == '{':
                depth += 1
            elif ch == '}':
                depth -= 1
                if depth == 0:
                    return self.html[start:i + 1]
        self.fail('unbalanced fetchAnomalyEvents braces')

    def test_fetch_uses_generation_try_catch_finally(self):
        body = self._fetch_fn_body()
        self.assertIn('++_anomalyFetchGen', body)
        self.assertIn('try', body)
        self.assertIn('catch', body)
        self.assertIn('finally', body)
        # Active-gen gate before mutating loading / results.
        self.assertRegex(
            body,
            r'finally\s*\{[^}]*gen\s*!==\s*_anomalyFetchGen',
            msg='finally must bail when superseded before clearing loading',
        )
        # Must not early-return on stale response OUTSIDE finally (legacy bug).
        # Allow the finally gate itself; forbid pre-finally stale returns that
        # skipped loading cleanup.
        pre_finally = body.split('finally', 1)[0]
        self.assertNotRegex(
            pre_finally,
            r'if\s*\(\s*gen\s*!==\s*_anomalyFetchGen[^)]*\)\s*return',
            msg='stale-gen return before finally reintroduces sticky Loading',
        )

    def test_mode_switch_resets_stale_results_and_hint(self):
        # Mode change clears foreign rows + loading; same-mode soft refresh keeps rows.
        self.assertIn("_anomalyFetchError = null", self.html)
        self.assertIn('events-limit-hint', self.html)
        self.assertIn('_resetAnomalyHint', self.html)
        self.assertIn('_anomalyRefreshing', self.html)
        idx_mode = self.html.index('function setDashboardMode')
        idx_events = self.html.index("pageId === 'events'", idx_mode)
        chunk = self.html[idx_events:idx_events + 1400]
        self.assertIn('anomalyData = []', chunk)
        self.assertIn('_anomalyLoading = true', chunk)
        self.assertIn('fetchAnomalyEvents()', chunk)
        self.assertIn('events-limit-hint', chunk)
        # Soft refresh must not wipe the table when context is unchanged.
        self.assertIn('Keep prior rows visible', chunk)

    def test_render_and_csv_scoped_to_observation_context(self):
        self.assertIn('observation_context', self.html)
        self.assertIn('downloadEventsCSV', self.html)
        # CSV and render both filter by dashboardMode / observation_context.
        csv_idx = self.html.index('function downloadEventsCSV')
        csv_chunk = self.html[csv_idx:csv_idx + 900]
        self.assertIn('observation_context', csv_chunk)
        self.assertIn('dashboardMode', csv_chunk)
        render_idx = self.html.index('function renderEvents')
        render_chunk = self.html[render_idx:render_idx + 2200]
        self.assertIn('_anomalyLoading', render_chunk)
        self.assertIn('_anomalyFetchError', render_chunk)
        self.assertIn('observation_context', render_chunk)

    def test_error_paths_covered_auth_and_abort(self):
        body = self._fetch_fn_body()
        self.assertIn('fetchError', body)
        self.assertIn('_anomalyFetchError', body)
        render_idx = self.html.index('function renderEvents')
        render_chunk = self.html[render_idx:render_idx + 1600]
        self.assertIn('Session expired', render_chunk)
        self.assertIn('AbortError', render_chunk)


if __name__ == '__main__':
    unittest.main()
