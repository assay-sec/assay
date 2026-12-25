// web-redesign S2 (criteria 22, 31, 32, 34): the pure geometry of the charts and the Overview model,
// proved in Node. Values come from the plan's criteria.
import test from 'node:test';
import assert from 'node:assert/strict';

import {
  buildSeries, layoutChart, niceTicks, nearestRun, runLabels, stepRun, summaryFacts, yMaxFor,
} from '../../src/assay/web/static/chart-geometry.js';
import {
  deltaText, deltaTone, moreCount, uncoveredKinds,
} from '../../src/assay/web/static/overview-model.js';

const box = { width: 340, height: 214, margin: { top: 14, right: 16, bottom: 28, left: 40 } };

test('layout: totals 0, 5, 10 with yMax 10 fill from floor to top, ticks 0 5 10', () => {
  const out = layoutChart({ ...box, series: [{ name: 'a', values: [0, 5, 10] }], kind: 'area', yMax: 10 });
  assert.deepEqual(out.yTicks.map((t) => t.value), [0, 5, 10]);
  assert.equal(out.floor, 186);
  assert.equal(out.yTicks[0].y, 186); // 0 at the floor
  assert.equal(out.yTicks[2].y, 14); // 10 at the top of the plot
  const pts = out.points.filter((p) => p.name === 'a');
  assert.equal(pts[0].y, 186);
  assert.equal(pts[2].y, 14);
  assert.equal(pts[1].y, 100);
  assert.equal(out.paths.length, 1);
  assert.ok(out.paths[0].d.startsWith('M40 186'));
});

test('layout: an all-zero series is a line on the floor without NaN', () => {
  const out = layoutChart({ ...box, series: [{ name: 'z', values: [0, 0, 0] }], kind: 'line' });
  assert.ok(out.points.every((p) => p.y === out.floor));
  assert.ok(!JSON.stringify(out).includes('NaN'));
  assert.deepEqual(out.yTicks.map((t) => t.value), [0, 1]);
});

test('layout: one run is one point and no path', () => {
  const out = layoutChart({ ...box, series: [{ name: 'a', values: [4] }], kind: 'line' });
  assert.equal(out.points.length, 1);
  assert.equal(out.paths.length, 0);
  assert.equal(out.xTicks.length, 1);
});

test('layout: an area stacks the series in order', () => {
  const out = layoutChart({
    ...box,
    series: [{ name: 'a', values: [2, 2] }, { name: 'b', values: [3, 3] }],
    kind: 'area',
    yMax: 10,
  });
  const b = out.points.filter((p) => p.name === 'b');
  assert.equal(b[0].y, 186 - (172 * 5) / 10); // 2 + 3 stacked
  assert.equal(b[0].value, 3);
});

test('nice ticks: steps of 1, 2 or 5 times a power of ten', () => {
  assert.deepEqual(niceTicks(10), [0, 5, 10]);
  assert.deepEqual(niceTicks(800), [0, 200, 400, 600, 800]);
  assert.deepEqual(niceTicks(0), [0, 1]);
  assert.deepEqual(niceTicks(7), [0, 2, 4, 6]);
});

test('chart: legend hides a series and the axis is rescaled, one stays visible', () => {
  const runs = [
    { counts: { critical: 0, high: 100 }, date: '2026-11-18T10:00:00Z' },
    { counts: { critical: 2, high: 4 }, date: '2026-11-19T10:00:00Z' },
  ];
  const series = buildSeries(runs, 'counts', ['critical', 'high']);
  assert.equal(yMaxFor(series, 'area'), 100);
  assert.equal(yMaxFor(series.filter((s) => s.name === 'critical'), 'area'), 2);
  assert.deepEqual(runLabels(runs), ['11-18', '11-19']);
  assert.equal(summaryFacts(series).name, 'critical');
  assert.deepEqual(summaryFacts(series), { name: 'critical', from: 0, to: 2 });
  assert.equal(summaryFacts(buildSeries(runs, 'counts', ['info'])), null);
});

test('chart: keyboard steps and the nearest run stay in range', () => {
  assert.equal(stepRun(-1, 5, 'ArrowRight'), 0);
  assert.equal(stepRun(4, 5, 'ArrowRight'), 4);
  assert.equal(stepRun(0, 5, 'ArrowLeft'), 0);
  assert.equal(stepRun(2, 5, 'ArrowLeft'), 1);
  assert.equal(nearestRun(5, { x: 40, w: 400 }, 40), 0);
  assert.equal(nearestRun(5, { x: 40, w: 400 }, 440), 4);
  assert.equal(nearestRun(5, { x: 40, w: 400 }, 9999), 4);
});

test('overview model: delta text, tone, uncovered kinds and the +N more count', () => {
  assert.equal(deltaText(3), '+3');
  assert.equal(deltaText(-3), '-3');
  assert.equal(deltaText(0), '0');
  assert.equal(deltaText(null), null);
  assert.equal(deltaTone(2), 'worse');
  assert.equal(deltaTone(-1), 'better');
  assert.equal(moreCount(15, 10), 5);
  const gaps = uncoveredKinds([
    { tool: 'trivy', kind: 'image', status: 'skipped', reason: 'docker not found' },
    { tool: 'semgrep', kind: 'sast', status: 'ran' },
    { tool: 'zap', kind: 'dast', status: 'failed', reason: 'x' },
    { tool: 'nuclei', kind: 'dast', status: 'ran' },
  ]);
  assert.deepEqual(gaps.map((g) => g.kind), ['image']);
});
