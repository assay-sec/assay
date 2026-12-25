// web-redesign S3 (criteria 40-45, 47, 49, 51): the pure rules of the findings table, the saved
// filters and the palette's findings, proved in Node with the values of the plan.
import test from 'node:test';
import assert from 'node:assert/strict';

import {
  changeIds, countBy, filterFindings, findingMatches, formatCount, moveActive, rowsFromReport,
  scrollFor, sortFindings, windowRows, MAX_ROW_ELEMENTS, ROW_HEIGHT,
} from '../../src/assay/web/static/table-model.js';
import {
  addFilter, loadFilters, MAX_NAME, removeFilter, writeFilters,
} from '../../src/assay/web/static/saved-filters.js';
import { buildHash, parseHash } from '../../src/assay/web/static/router.js';
import { buildGroups } from '../../src/assay/web/static/palette-model.js';

function row(id, severity, title, extra = {}) {
  return {
    id, severity, title, where: 'src/a.py:1', kind: 'sast', tools: ['semgrep'], tool: 'semgrep',
    ruleId: 'rule.x', state: 'needs_validation', note: null, ...extra,
  };
}

test('filter: OR inside a group, AND between groups', () => {
  const rows = [
    row('1', 'high', 'a'), row('2', 'critical', 'b'),
    row('3', 'high', 'c', { tools: ['trivy'], tool: 'trivy' }), row('4', 'low', 'd'),
  ];
  assert.deepEqual(filterFindings(rows, { sev: ['high', 'critical'] }).map((r) => r.id), ['1', '2', '3']);
  assert.deepEqual(filterFindings(rows, { sev: 'high,critical' }).map((r) => r.id), ['1', '2', '3']);
  assert.deepEqual(filterFindings(rows, { sev: ['high'], tool: ['semgrep'] }).map((r) => r.id), ['1']);
  assert.equal(filterFindings(rows, { q: '' }).length, 4); // an empty search keeps everything
});

test('filter: the search matches title, location, rule id, id and tool without case', () => {
  const rows = [
    row('aaa1', 'high', 'SQL injection'), row('bbb2', 'high', 'xss', { where: 'db/Sql.py:3' }),
    row('ccc3', 'high', 'other', { ruleId: 'python.sql.x' }), row('ddd4', 'high', 'nope'),
  ];
  assert.deepEqual(filterFindings(rows, { q: 'sql' }).map((r) => r.id), ['aaa1', 'bbb2', 'ccc3']);
  assert.deepEqual(filterFindings(rows, { q: 'DDD4' }).map((r) => r.id), ['ddd4']);
  assert.deepEqual(filterFindings(rows, { q: 'semgrep' }).length, 4);
});

test('filter: rejected findings are hidden unless asked, change ids narrow the list', () => {
  const rows = [];
  for (let i = 0; i < 10; i += 1) rows.push(row(String(i), 'high', 't' + i, i < 2 ? { state: 'rejected' } : {}));
  assert.equal(filterFindings(rows, {}).length, 8);
  assert.equal(filterFindings(rows, { rejected: true }).length, 10);
  assert.deepEqual(filterFindings(rows, { ids: new Set(['5', '6', '1']) }).map((r) => r.id), ['5', '6']);
  const diff = { entered: [{ id: 'n1' }], changed: [{ id: 'c1' }, { id: 'c2' }] };
  assert.deepEqual([...changeIds(diff, 'new')], ['n1']);
  assert.deepEqual([...changeIds(diff, 'severity')], ['c1', 'c2']);
});

test('sort: severity first, then title and id; a second use reverses; ties by id', () => {
  const rows = [row('1', 'high', 'b'), row('2', 'critical', 'z'), row('3', 'high', 'a')];
  assert.deepEqual(sortFindings(rows).map((r) => r.title), ['z', 'a', 'b']);
  assert.deepEqual(sortFindings(rows, 'title', 'asc').map((r) => r.title), ['a', 'b', 'z']);
  assert.deepEqual(sortFindings(rows, 'title', 'desc').map((r) => r.title), ['z', 'b', 'a']);
  const same = [row('9', 'low', 'x'), row('2', 'low', 'x'), row('5', 'low', 'x')];
  assert.deepEqual(sortFindings(same, 'tool', 'asc').map((r) => r.id), ['2', '5', '9']);
  assert.deepEqual(sortFindings(same, 'tool', 'desc').map((r) => r.id), ['2', '5', '9']);
  assert.equal(rows[0].id, '1'); // the input is not changed
});

test('window: 1765 rows render at most 60, the space left out keeps the scroll bar honest', () => {
  for (const scrollTop of [0, 5000, 31000, 63000]) {
    const w = windowRows({ total: 1765, scrollTop, viewport: 900 });
    assert.ok(w.end - w.start <= MAX_ROW_ELEMENTS, `at ${scrollTop}`);
    assert.equal(w.before + (w.end - w.start) * ROW_HEIGHT + w.after, 1765 * ROW_HEIGHT);
  }
  const top = windowRows({ total: 1765, scrollTop: 0, viewport: 900 });
  assert.equal(top.start, 0);
  assert.ok(top.end >= 25 + 10); // the visible rows plus the spare
  const middle = windowRows({ total: 1765, scrollTop: 36 * 500, viewport: 900 });
  assert.equal(middle.start, 490); // 10 spare rows above the first visible
  const huge = windowRows({ total: 1765, scrollTop: 0, viewport: 5000 });
  assert.equal(huge.end - huge.start, MAX_ROW_ELEMENTS);
  const whole = windowRows({ total: 100, scrollTop: 0, viewport: 300 });
  assert.deepEqual(whole, { start: 0, end: 100, before: 0, after: 0 }); // 100 or fewer: all rows
});

test('keyboard: j and k stay inside the list and reach row 500', () => {
  assert.equal(moveActive(0, 5, 'prev'), 0);
  assert.equal(moveActive(4, 5, 'next'), 4);
  assert.equal(moveActive(-1, 5, 'next'), 0);
  let index = 0;
  for (let i = 0; i < 499; i += 1) index = moveActive(index, 1765, 'next');
  assert.equal(index, 499); // the 500th row
  assert.equal(moveActive(-1, 0, 'next'), -1);
  assert.equal(scrollFor(500, 0, 900), 500 * ROW_HEIGHT + ROW_HEIGHT - 900);
  assert.equal(scrollFor(2, 0, 900), 0);
});

test('rows from the report data flatten groups and keep notes', () => {
  const data = {
    groups: [{
      kind: 'sast', rule_id: 'r1',
      occurrences: [{ id: 'a', severity: 'high', state: 'confirmed', title: 'T', where: 'f:1', tools: ['semgrep', 'codeql'], note: { status: 'accepted', text: 'x' } }],
      extra: [{ id: 'b', severity: 'low', state: 'rejected', title: 'U', where: 'g:2', tools: ['semgrep'] }],
    }],
  };
  const rows = rowsFromReport(data);
  assert.equal(rows.length, 2);
  assert.equal(rows[0].tool, 'semgrep, codeql');
  assert.equal(rows[0].note.status, 'accepted');
  assert.equal(rows[1].kind, 'sast');
  assert.deepEqual(countBy(rows, 'tool'), { semgrep: 2, codeql: 1 });
  assert.equal(formatCount(1765), '1,765');
});

test('saved filters: at most 10, names up to 40 characters, a failing storage still works', () => {
  let list = [];
  for (let i = 0; i < 10; i += 1) {
    const r = addFilter(list, 'f' + i, { sev: 'high' });
    assert.ok(r.ok);
    list = r.list;
  }
  const eleventh = addFilter(list, 'one more', { sev: 'low' });
  assert.equal(eleventh.ok, false);
  assert.equal(eleventh.error, 'limit');
  assert.equal(addFilter(list, 'f3', { sev: 'low' }).list.length, 10); // same name replaces
  assert.equal(addFilter([], '   ').error, 'name');
  const long = addFilter([], 'x'.repeat(60), { q: 'a' });
  assert.equal(long.list[0].name.length, MAX_NAME);
  assert.deepEqual(addFilter([], 'n', { sev: 'high', junk: 'x', q: '' }).list[0].params, { sev: 'high' });
  assert.deepEqual(removeFilter(list, 'f0').length, 9);
  const data = {};
  const memory = { getItem: (k) => data[k] ?? null, setItem: (k, v) => { data[k] = v; } };
  assert.equal(writeFilters(memory, 'sast', list), true);
  assert.equal(loadFilters(memory, 'sast').length, 10);
  const broken = { getItem() { throw new Error('x'); }, setItem() { throw new Error('x'); } };
  assert.equal(writeFilters(broken, 'secrets', list.slice(0, 2)), false);
  assert.equal(loadFilters(broken, 'secrets').length, 2); // kept for the session
});

test('palette findings: up to 8, id prefix only from 4 characters, rejected left out', () => {
  const rows = [];
  for (let i = 0; i < 12; i += 1) rows.push(row('abcd' + i, 'high', 'SQL case ' + i));
  rows.push(row('zzzz1', 'high', 'SQL hidden', { state: 'rejected' }));
  assert.equal(findingMatches(rows, 'sql').length, 8);
  assert.equal(findingMatches(rows, 'zz').length, 0); // too short for an id prefix
  assert.deepEqual(findingMatches(rows, 'abcd3').map((r) => r.id), ['abcd3']);
  assert.equal(findingMatches(rows, 'hidden').length, 0);
  const groups = buildGroups(
    { query: 'sql', actions: [], runs: [], findings: (q) => findingMatches(rows, q).map((r) => ({ id: r.id, label: r.title })) },
    { actions: 'A', runs: 'R', findings: 'F' },
  );
  assert.equal(groups[0].id, 'findings');
  assert.equal(groups[0].items.length, 8);
});

test('router: the rejected flag is part of the hash', () => {
  const parsed = parseHash('#/findings?sev=high&rejected=1&sort=title&dir=desc&change=new');
  assert.deepEqual(parsed.params, { sev: 'high', rejected: '1', sort: 'title', dir: 'desc', change: 'new' });
  assert.equal(parseHash('#/findings?rejected=yes').params.rejected, undefined);
  assert.ok(buildHash('findings', null, { rejected: '1', sev: 'high' }).includes('rejected=1'));
});
