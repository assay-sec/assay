import test from 'node:test';
import assert from 'node:assert/strict';
import {
  atOrAbove, coverageRows, fixFirst, reproducedCount, tacticStrip, toolFindingCounts, toolsSummary,
  topWithRows, trendBars,
} from '../../src/assay/web/static/overview-model.js';

const counts = { critical: 3, high: 45, medium: 61, low: 52, info: 17 };

test('at or above counts the limit and everything worse', () => {
  assert.equal(atOrAbove(counts, 'high'), 48);
  assert.equal(atOrAbove(counts, 'critical'), 3);
  assert.equal(atOrAbove(counts, 'info'), 178);
  assert.equal(atOrAbove(counts, null), null);
  assert.equal(atOrAbove(counts, 'bogus'), null);
});

test('coverage rows merge a tool that covers two kinds', () => {
  const cov = [
    { tool: 'trivy', kind: 'sca', status: 'ran', reason: null },
    { tool: 'trivy', kind: 'iac', status: 'failed', reason: 'x' },
    { tool: 'zap', kind: 'dast', status: 'skipped', reason: 'no target' },
    { tool: 'nuclei', kind: 'dast', status: 'failed', reason: 'boom' },
  ];
  const rows = coverageRows(cov, { trivy: 22 });
  assert.deepEqual(rows.map((r) => [r.tool, r.status, r.findings]), [
    ['trivy', 'ran', 22], ['zap', 'skipped', 0], ['nuclei', 'failed', 0],
  ]);
  assert.deepEqual(rows[0].kinds, ['sca', 'iac']);
  assert.deepEqual(toolsSummary(cov), { ran: 1, total: 3 });
});

test('tool counts, hunter reproductions, top join, fix first', () => {
  const rows = [
    { id: 'a', tools: ['trivy', 'semgrep'], replayed: false, state: 'confirmed' },
    { id: 'b', tools: ['hunter'], replayed: true, state: 'needs_validation' },
    { id: 'c', tools: ['hunter'], replayed: false },
  ];
  assert.deepEqual(toolFindingCounts(rows), { trivy: 1, semgrep: 1, hunter: 2 });
  assert.equal(reproducedCount(rows), 1);
  assert.deepEqual(topWithRows([{ id: 'b', title: 'x' }, { id: 'z', title: 'y' }], rows, 8).map((f) => [f.tools, f.state]), [
    [['hunter'], 'needs_validation'], [[], null],
  ]);
  const items = [{ fix_version: null }, { fix_version: '1' }, { fix_version: '2' }];
  assert.equal(fixFirst(items, 1).length, 1);
  assert.equal(fixFirst(items, 5).length, 2);
});

test('trend bars keep the last ten runs with their totals; the tactic strip counts distinct findings', () => {
  const runs = Array.from({ length: 12 }, (_, i) => ({
    id: 'r' + i, date: '2026-12-' + String(i + 1).padStart(2, '0') + 'T10:00:00+00:00', counts: { high: i },
  }));
  const bars = trendBars(runs, 10);
  assert.equal(bars.length, 10);
  assert.equal(bars[0].id, 'r2');
  assert.equal(bars[9].total, 11);
  assert.equal(bars[9].label, '12-12');
  const matrix = { tactics: [{ tactic: 'initial-access', techniques: [
    { id: 'T1190', finding_ids: ['a', 'b'] }, { id: 'T1078', finding_ids: ['b'] }] }] };
  assert.deepEqual(tacticStrip(matrix), [{ tactic: 'initial-access', count: 2 }]);
  assert.deepEqual(tacticStrip(null), []);
});
