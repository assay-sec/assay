import test from 'node:test';
import assert from 'node:assert/strict';
import {
  attachExtras, firstPlusMore, firstSeenIndex, intersectIds, selectedRows, tacticFilterIds,
  tacticIndex, toCsv, toggleAll, toggleId,
} from '../../src/assay/web/static/findings-model.js';
import { cutText as summaryText, SUMMARY_MAX } from '../../src/assay/web/static/finding-details-model.js';
import { buildHash, parseHash } from '../../src/assay/web/static/router.js';

const matrix = { tactics: [
  { tactic: 'initial-access', techniques: [{ id: 'T1190', finding_ids: ['a', 'b'] }] },
  { tactic: 'execution', techniques: [{ id: 'T1190', finding_ids: ['a', 'b'] }, { id: 'T1059', finding_ids: ['a'] }] },
] };

test('tactic index, filter ids and extras', () => {
  const index = tacticIndex(matrix);
  assert.deepEqual(index.counts, { 'initial-access': 2, execution: 2 });
  assert.deepEqual(index.byFinding.get('a').techniques, ['T1190', 'T1059']);
  assert.deepEqual(index.byFinding.get('a').tactics, ['initial-access', 'execution']);
  assert.deepEqual(Array.from(tacticFilterIds(index, 'execution')).sort(), ['a', 'b']);
  assert.equal(tacticFilterIds(index, ''), null);
  const rows = attachExtras([{ id: 'a' }, { id: 'z' }], { index, firstSeen: new Map([['a', '2026-11-20']]) });
  assert.deepEqual(rows.map((r) => [r.attack.length, r.firstSeen]), [[2, '2026-11-20'], [0, null]]);
  assert.deepEqual(Array.from(intersectIds(new Set(['a', 'b']), null, new Set(['b', 'c']))), ['b']);
  assert.equal(intersectIds(null, null), null);
});

test('first seen comes from the history run of the finding, also by its last id', () => {
  const history = {
    runs: [{ id: 'r1', date: '2026-11-20T12:00:00+00:00' }, { id: 'r2', date: '2026-12-10T10:00:00+00:00' }],
    findings: [{ id: 'x', last_id: 'y', first_seen: 'r1' }, { id: 'q', first_seen: 'gone' }],
  };
  const map = firstSeenIndex(history);
  assert.equal(map.get('x'), '2026-11-20');
  assert.equal(map.get('y'), '2026-11-20');
  assert.equal(map.has('q'), false);
  assert.equal(firstSeenIndex(null).size, 0);
});

test('cells: CWE and ATT&CK show the first, a count of the rest, or a dash', () => {
  assert.equal(firstPlusMore([]), '—');
  assert.equal(firstPlusMore(['CWE-89']), 'CWE-89');
  assert.equal(firstPlusMore(['CWE-89', 'CWE-79', 'CWE-1']), 'CWE-89 +2');
  assert.equal(firstPlusMore(undefined), '—');
  assert.equal(firstPlusMore(['T1190', 'T1059']), 'T1190 +1');
});

test('csv quotes, doubles quotes and neutralises formulas', () => {
  const csv = toCsv([{
    id: 'a', severity: 'high', state: 'confirmed', kind: 'sast', title: '=cmd|" x', where: 'a,b.js:1',
    tools: ['semgrep', 'codeql'], cwe: ['CWE-89'], attack: [], firstSeen: '2026-11-20',
  }]);
  const lines = csv.split('\n');
  assert.equal(lines[0], 'id,severity,state,kind,title,location,tools,cwe,attack,first_seen');
  assert.equal(lines[1], 'a,high,confirmed,sast,"\'=cmd|"" x","a,b.js:1",semgrep codeql,CWE-89,,2026-11-20');
  assert.equal(lines.length, 3);
});

test('selection toggles, select all and what a filter hides', () => {
  let sel = toggleId(new Set(), 'a');
  assert.deepEqual(Array.from(sel), ['a']);
  sel = toggleId(sel, 'a');
  assert.equal(sel.size, 0);
  sel = toggleAll(new Set(['a']), ['a', 'b']);
  assert.deepEqual(Array.from(sel).sort(), ['a', 'b']);
  assert.equal(toggleAll(sel, ['a', 'b']).size, 0);
  assert.deepEqual(selectedRows([{ id: 'b' }, { id: 'c' }], new Set(['a', 'b'])).map((r) => r.id), ['b']);
});

test('preview summary is cut at a word with an ellipsis; the tactic filter lives in the hash', () => {
  assert.equal(summaryText('  short  '), 'short');
  assert.equal(summaryText(null), '');
  const long = 'word '.repeat(300);
  const cut = summaryText(long);
  assert.ok(cut.length <= SUMMARY_MAX + 1 && cut.endsWith('…'));
  const hash = buildHash('findings', null, { sev: 'high', tactic: 'execution', run: 'r1' });
  assert.equal(hash, '#/findings?run=r1&sev=high&tactic=execution');
  assert.equal(parseHash(hash).params.tactic, 'execution');
});
