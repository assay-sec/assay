// web-redesign fix pass (review P5, V1, V3, V4, V10): the values of the decisions, run against the
// real modules with a small fake DOM where a view is involved.
import test from 'node:test';
import assert from 'node:assert/strict';

import { installDom } from './fake-dom.mjs';
import { layoutChart } from '../../src/assay/web/static/chart-geometry.js';
import { renderChart } from '../../src/assay/web/static/charts.js';
import { findingMatches, splitLocation } from '../../src/assay/web/static/table-model.js';
import { searchPalette } from '../../src/assay/web/static/palette-model.js';
import { setStrings } from '../../src/assay/web/static/i18n.js';
import {
  createEmptyState, driverLine, suggestionKeys,
} from '../../src/assay/web/static/chat-empty.js';
import { factsOf } from '../../src/assay/web/static/finding-model.js';
import { runDateLabel } from '../../src/assay/web/static/shell-model.js';

const RUNS = [
  { id: 'r1', date: '2026-11-17T10:00:00Z', commit: 'aaaaaaa', counts: { critical: 1, high: 10 }, kinds: { sast: 5, sca: 6 } },
  { id: 'r2', date: '2026-11-18T10:00:00Z', commit: 'bbbbbbb', counts: { critical: 2, high: 20 }, kinds: { sast: 9, sca: 13 } },
  { id: 'r3', date: '2026-11-19T10:00:00Z', commit: 'ccccccc', counts: { critical: 4, high: 80 }, kinds: { sast: 30, sca: 54 } },
];

function chartConfig(extra = {}) {
  return Object.assign({
    title: 'Findings by severity', kind: 'area', names: ['critical', 'high'], field: 'counts', runs: RUNS,
    label: (n) => n, cls: (n) => 'series-' + n, markers: false,
  }, extra);
}

test('location: the directory gives way, the file name and line stay whole', () => {
  assert.deepEqual(splitLocation('src/sample_app/api/public_api.py:17'), ['src/sample_app/api/', 'public_api.py:17']);
  assert.deepEqual(splitLocation('uv.lock'), ['', 'uv.lock']);
  assert.deepEqual(splitLocation('certifi 2026.7.22 (sample-app:local)'), ['', 'certifi 2026.7.22 (sample-app:local)']);
  assert.deepEqual(splitLocation('GET http://sample-app:4242/w/workflow/'), ['GET http://sample-app:4242/w/', 'workflow/']);
  assert.deepEqual(splitLocation(''), ['', '']);
});

test('chart labels: ends that collide get no label, ends that are apart keep theirs', () => {
  const apart = [
    { name: 'a', values: [0, 40] }, { name: 'b', values: [0, 10] }, { name: 'c', values: [0, 0] },
  ];
  const lines = layoutChart({ width: 640, height: 250, series: apart.slice(0, 2), kind: 'line', yMax: 40 });
  assert.deepEqual(lines.labels.map((l) => l.name), ['a', 'b']);
  const pile = ['a', 'b', 'c', 'd'].map((name, i) => ({ name, values: [0, i] }));
  const crowded = layoutChart({ width: 640, height: 250, series: pile, kind: 'line', yMax: 40 });
  assert.deepEqual(crowded.labels, []); // four ends within a few px: the legend names them
});

test('finding search: every term must match (two terms, one of them missing, finds nothing)', () => {
  const rows = [
    { id: 'aaaa1111', title: 'SQL injection in login', where: 'src/db.py:3', ruleId: 'sqli', tool: 'semgrep', state: 'confirmed' },
    { id: 'bbbb2222', title: 'SQL query log', where: 'src/log.py:9', ruleId: 'log', tool: 'semgrep', state: 'confirmed' },
  ];
  assert.deepEqual(findingMatches(rows, 'sql injection').map((r) => r.id), ['aaaa1111']);
  assert.deepEqual(findingMatches(rows, 'sql nothing'), []);
  const items = [{ id: '1', label: 'Go to Secrets' }, { id: '2', label: 'Go to Runs' }];
  assert.deepEqual(searchPalette(items, 'go secrets').map((i) => i.id), ['1']);
  assert.deepEqual(searchPalette(items, 'secrets zzz'), []);
});

test('chart legend: a click toggles aria-pressed and the last visible series cannot be hidden', () => {
  const host = installDom();
  renderChart(host, chartConfig());
  const buttons = host.byClass('legend-item');
  assert.equal(buttons.length, 2);
  assert.deepEqual(buttons.map((b) => b.getAttribute('aria-pressed')), ['true', 'true']);
  buttons[0].click();
  let now = host.byClass('legend-item');
  assert.deepEqual(now.map((b) => b.getAttribute('aria-pressed')), ['false', 'true']);
  now[1].click(); // the only visible one stays
  now = host.byClass('legend-item');
  assert.deepEqual(now.map((b) => b.getAttribute('aria-pressed')), ['false', 'true']);
  now[0].click();
  assert.deepEqual(host.byClass('legend-item').map((b) => b.getAttribute('aria-pressed')), ['true', 'true']);
});

test('opened run: the chart marks it, fades the newer runs and the legend counts follow it', () => {
  const host = installDom();
  renderChart(host, chartConfig({ openedId: 'r2' }));
  const values = host.byClass('legend-value').map((n) => n.textContent);
  assert.deepEqual(values, ['2', '20']); // run r2, not the newest r3 (4 and 80)
  assert.equal(host.findAll((e) => e.classes().includes('opened-line')).length, 1);
  assert.equal(host.findAll((e) => e.classes().includes('newer-zone')).length, 1);
  assert.equal(host.findAll((e) => e.classes().includes('opened-label')).length, 1);
  const latest = installDom();
  renderChart(latest, chartConfig({ openedId: 'r3' }));
  assert.deepEqual(latest.byClass('legend-value').map((n) => n.textContent), ['4', '80']);
  assert.equal(latest.findAll((e) => e.classes().includes('newer-zone')).length, 0); // nothing is newer
  const none = installDom();
  renderChart(none, chartConfig());
  assert.equal(none.findAll((e) => e.classes().includes('opened-line')).length, 0);
});

test('assistant empty state: prompts for the view fill the composer and never send', () => {
  setStrings({ sug_critical: 'Explain the critical findings', sug_explain: 'Explain this finding',
    assistant_driver: 'Driver: {driver}{model}. Ceiling per conversation: {usd}, {minutes} min, {steps} steps.',
    assistant_driver_default: ' (default)', assistant_no_cost_cap: 'no cost cap' });
  assert.deepEqual(suggestionKeys('overview'), ['sug_critical', 'sug_changed', 'sug_exploitable']);
  assert.equal(suggestionKeys('finding').length, 4);
  assert.deepEqual(suggestionKeys('sast'), suggestionKeys('findings'));
  assert.ok(suggestionKeys('runs').length >= 3 && suggestionKeys('runs').length <= 4);
  installDom();
  const filled = [];
  let view = 'overview';
  const empty = createEmptyState({
    view: () => view, fill: (text) => filled.push(text),
    loadDriver: () => Promise.resolve({ driver: 'claude-code', model: 'sonnet', max_usd: 2, max_minutes: 30, max_steps: 40, is_default: true }),
  });
  const buttons = empty.el.byClass('suggest');
  assert.equal(buttons.length, 3);
  buttons[0].click();
  assert.deepEqual(filled, ['Explain the critical findings']); // the composer gets the text, once
  view = 'finding';
  empty.redraw();
  assert.equal(empty.el.byClass('suggest').length, 4);
  assert.equal(empty.el.byClass('suggest')[0].textContent, 'Explain this finding');
  assert.equal(driverLine({ driver: 'claude-code', model: 'sonnet', max_usd: 2, max_minutes: 30, max_steps: 40, is_default: true }),
    'Driver: claude-code (default) (sonnet). Ceiling per conversation: $2.00, 30 min, 40 steps.');
  assert.equal(driverLine({ driver: 'openai', model: '', max_usd: null, max_minutes: 5, max_steps: 9 }),
    'Driver: openai. Ceiling per conversation: no cost cap, 5 min, 9 steps.');
});

test('facts: an image finding says image and target, not file', () => {
  const facts = factsOf({
    kind: 'image', location: { image: 'sample-app:local', target: 'Python', package: 'certifi', installed_version: '2026.7.22' },
  });
  const keys = facts.map((f) => f[0]);
  assert.deepEqual(keys, ['fact_package', 'fact_version', 'fact_image', 'fact_target']);
  assert.ok(!keys.includes('fact_file'));
  assert.deepEqual(factsOf({ kind: 'sca', location: { path: 'uv.lock', package: 'x' } }).map((f) => f[0]), ['fact_package', 'fact_file']);
});

test('compared with: a run is named by its date, not by its id', () => {
  const runs = [{ id: '2026-11-16T10-00-00Z', date: '2026-11-16T10:20:11+00:00' }];
  assert.equal(runDateLabel(runs, '2026-11-16T10-00-00Z'), '2026-11-16 10:20');
  assert.equal(runDateLabel(runs, 'other'), 'other');
});
