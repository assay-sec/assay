// live-logs S2 (criteria 22-26, 31, 37): the pure rules of the log viewer, proved in Node with the
// values of the plan.
import test from 'node:test';
import assert from 'node:assert/strict';

import {
  clock, COPY_MAX, copyText, cursorParam, duration, filterFromParams, filterIndexes, hasError,
  heightPrefix, highlightParts, JSON_MIN, looksJson, marker, MARGIN, MAX_ROWS, mergeBatch, newStore,
  nextError, PAGE, paramsFromFilter, pickSource, prettyJson, resetSource, windowByHeights,
  windowLines, wrapLines,
} from '../../src/assay/web/static/logs-model.js';

const rec = (seq, line, extra = {}) => ({
  ts: '2026-11-20T14:03:' + String(seq % 60).padStart(2, '0') + '.000Z', seq, source: 'semgrep',
  stream: 'stdout', level: 'info', line, ...extra,
});

test('filter: substring search ignores case and the empty search shows all', () => {
  const lines = [rec(1, 'request timeout'), rec(2, 'ok'), rec(3, 'Timeout again')];
  assert.deepEqual(filterIndexes(lines, { q: 'TIMEOUT' }), [0, 2]);
  assert.deepEqual(filterIndexes(lines, { q: '' }), [0, 1, 2]);
});

test('filter: level is a floor and streams are OR inside the group, AND with the search', () => {
  const lines = [
    rec(1, 'a timeout', { level: 'warn' }),
    rec(2, 'b timeout', { level: 'error', stream: 'stderr' }),
    rec(3, 'c', { level: 'info' }),
    rec(4, 'timeout d', { level: 'debug', stream: 'event' }),
  ];
  assert.deepEqual(filterIndexes(lines, { level: 'warn' }), [0, 1]);
  assert.deepEqual(filterIndexes(lines, { streams: ['stderr', 'event'] }), [1, 3]);
  assert.deepEqual(filterIndexes(lines, { q: 'timeout', streams: ['stderr'], level: 'warn' }), [1]);
  assert.deepEqual(filterIndexes(lines, { source: 'gitleaks' }), []);
});

test('filter: the hash round trip drops what is not valid', () => {
  const filter = filterFromParams({ q: 'timeout', stream: 'stderr,bogus', level: 'warn' });
  assert.deepEqual(filter, { q: 'timeout', streams: ['stderr'], level: 'warn' });
  assert.deepEqual(paramsFromFilter(filter), { q: 'timeout', stream: 'stderr', level: 'warn' });
  assert.deepEqual(filterFromParams({ level: 'loud' }), { q: '', streams: [], level: '' });
});

test('window: 100 000 lines keep at most 200 rows in the page', () => {
  for (const scrollTop of [0, 1234, 999999, 1999000]) {
    const win = windowLines({ total: 100000, scrollTop, viewport: 900 });
    assert.ok(win.end - win.start <= 200, 'rows ' + (win.end - win.start));
    assert.equal(win.before, win.start * 20);
    assert.equal(win.after, (100000 - win.end) * 20);
  }
  const first = windowLines({ total: 100000, scrollTop: 0, viewport: 900 });
  assert.equal(first.start, 0);
  assert.ok(first.end >= Math.ceil(900 / 20) + 20, 'visible rows plus the margin of 20');
  const last = windowLines({ total: 100000, scrollTop: 2000000, viewport: 900 });
  assert.equal(last.end, 100000);
  assert.deepEqual(windowLines({ total: 0, scrollTop: 0, viewport: 900 }), {
    start: 0, end: 0, before: 0, after: 0,
  });
});

test('window: wrapped lines use their own heights', () => {
  const lines = Array.from({ length: 50000 }, (_, i) => rec(i, i % 2 ? 'x'.repeat(300) : 'short'));
  const indexes = lines.map((_, i) => i);
  const prefix = heightPrefix(lines, indexes, 100);
  assert.equal(wrapLines('x'.repeat(300), 100), 3);
  assert.equal(prefix[2] - prefix[1], 60);
  assert.equal(prefix[1] - prefix[0], 20);
  const win = windowByHeights({ prefix, scrollTop: 400000, viewport: 800 });
  assert.ok(win.end - win.start <= 200);
  assert.equal(win.before, prefix[win.start]);
  const measured = new WeakMap([[lines[0], 55]]);
  assert.equal(heightPrefix(lines, [0], 100, measured)[1], 55);
});

test('merge: a batch seen twice, and an overlap after a reconnect, add each line once', () => {
  const store = newStore();
  const lines = Array.from({ length: 200 }, (_, i) => rec(i + 1, 'l' + i));
  assert.equal(mergeBatch(store, { source: 'semgrep', from: 0, next: 4000, lines }), 200);
  assert.equal(mergeBatch(store, { source: 'semgrep', from: 0, next: 4000, lines }), 0);
  const more = Array.from({ length: 50 }, (_, i) => rec(201 + i, 'm' + i));
  assert.equal(mergeBatch(store, { source: 'semgrep', from: 4000, next: 5000, lines: more }), 50);
  const overlap = lines.slice(150).concat(more).concat([rec(251, 'n')]);
  assert.equal(mergeBatch(store, { source: 'semgrep', from: 3000, next: 5100, lines: overlap }), 1);
  assert.equal(store.lines.length, 251);
  assert.deepEqual(new Set(store.lines.map((r) => r.seq)).size, 251);
  assert.equal(cursorParam(store, ['semgrep', 'gitleaks']), 'semgrep:5100,gitleaks:0');
});

test('merge: lines of several sources sort by ts, then source, then seq', () => {
  const store = newStore();
  const a = { ...rec(1, 'a'), ts: '2026-11-20T14:00:02.000Z' };
  const b = { ...rec(1, 'b'), source: 'gitleaks', ts: '2026-11-20T14:00:01.000Z' };
  const c = { ...rec(2, 'c'), source: 'gitleaks', ts: '2026-11-20T14:00:02.000Z' };
  mergeBatch(store, { source: 'semgrep', from: 0, next: 10, lines: [a] });
  mergeBatch(store, { source: 'gitleaks', from: 0, next: 20, lines: [b, c] });
  assert.deepEqual(store.lines.map((r) => r.line), ['b', 'c', 'a']);
  resetSource(store, 'gitleaks');
  assert.deepEqual(store.lines.map((r) => r.line), ['a']);
  assert.equal(store.next.gitleaks, undefined);
});

test('error: jump goes to the next error, wraps to the first, and is -1 without one', () => {
  const lines = [rec(1, 'a'), rec(2, 'b', { level: 'error' }), rec(3, 'c'), rec(4, 'd', { level: 'error' })];
  const all = [0, 1, 2, 3];
  assert.equal(nextError(lines, all, -1), 1);
  assert.equal(nextError(lines, all, 1), 3);
  assert.equal(nextError(lines, all, 3), 1);
  assert.equal(hasError(lines, [0, 2]), false);
  assert.equal(nextError(lines, [0, 2], -1), -1);
});

test('highlight: hits are marked ignoring case, and capped per line', () => {
  assert.deepEqual(highlightParts('Request TimeOut now', 'timeout'), [
    { text: 'Request ', hit: false }, { text: 'TimeOut', hit: true }, { text: ' now', hit: false },
  ]);
  assert.deepEqual(highlightParts('plain', ''), [{ text: 'plain', hit: false }]);
  assert.equal(highlightParts('a'.repeat(1000), 'a').filter((p) => p.hit).length, 20);
  // the marked text is data: an <img> line stays literal text in the pieces
  assert.equal(highlightParts('<img src=x onerror=alert(1)>', 'x')[0].text, '<img src=');
});

test('format: clock, marker, duration and copy limits', () => {
  assert.equal(clock('2026-11-20T14:03:22.123Z'), '14:03:22.123');
  assert.equal(clock('2026-11-20T14:03:22Z'), '14:03:22.000');
  assert.equal(clock(''), '--:--:--.---');
  assert.equal(marker({ level: 'error', stream: 'stdout' }), 'ERR');
  assert.equal(marker({ level: 'warn', stream: 'stdout' }), 'WARN');
  assert.equal(marker({ level: 'info', stream: 'stderr' }), 'stderr');
  assert.equal(marker({ level: 'info', stream: 'stdout' }), '');
  assert.equal(duration('2026-11-20T14:00:00Z', '2026-11-20T14:00:01.500Z'), '1.5 s');
  assert.equal(duration('2026-11-20T14:00:00Z', '2026-11-20T14:03:04Z'), '3 m 04 s');
  const lines = Array.from({ length: 6000 }, (_, i) => rec(i + 1, 'l' + i));
  const out = copyText(lines, lines.map((_, i) => i), false);
  assert.equal(out.count, 5000);
  assert.equal(out.cut, true);
  assert.equal(copyText(lines, [0, 1], true).text.split('\n')[0].includes('semgrep'), true);
});

test('source pick: the wanted source, else the first with an error, else the first', () => {
  const sources = [
    { source: 'gitleaks', status: 'done' }, { source: 'semgrep', status: 'failed' },
    { source: 'trivy', status: 'done' },
  ];
  assert.equal(pickSource(sources, 'trivy'), 'trivy');
  assert.equal(pickSource(sources, 'nope'), 'semgrep');
  assert.equal(pickSource(sources.map((s) => ({ ...s, status: 'done' })), undefined), 'gitleaks');
  assert.equal(pickSource([], 'x'), null);
});

// review P7: the literals the plan names are pinned by value, so a changed constant fails here.
test('window: the margin is 20 rows and the page never holds more than 200', () => {
  assert.equal(MARGIN, 20);
  assert.equal(MAX_ROWS, 200);
  const win = windowLines({ total: 100000, scrollTop: 10000, viewport: 400 }); // first row 500
  assert.equal(win.start, 500 - 20);
  assert.equal(win.end, 500 + Math.ceil(400 / 20) + 1 + 20);
  const huge = windowLines({ total: 100000, scrollTop: 10000, viewport: 100000 });
  assert.equal(huge.end - huge.start, 200);
});

test('copy: 5 000 filtered lines are copied whole and the 5 001st is cut', () => {
  assert.equal(COPY_MAX, 5000);
  const lines = Array.from({ length: 5001 }, (_, i) => rec(i + 1, 'l' + i));
  const all = lines.map((_, i) => i);
  const exact = copyText(lines, all.slice(0, 5000), false);
  assert.deepEqual([exact.count, exact.cut], [5000, false]);
  const over = copyText(lines, all, false);
  assert.deepEqual([over.count, over.cut], [5000, true]);
});

test('page: a source loads 1 000 lines at a time', () => {
  assert.equal(PAGE, 1000);
});

// review P11: long JSON lines read indented, and only real JSON objects or arrays are touched.
test('json: a long object or array is indented, anything else is left alone', () => {
  const body = '{"basket":{"id":6,"items":[' + '{"product":"apple juice","qty":2},'.repeat(4) + '{"x":1}]}}';
  assert.ok(body.length >= JSON_MIN);
  const pretty = prettyJson(body);
  assert.ok(pretty.includes('\n  "basket": {'), pretty);
  assert.deepEqual(JSON.parse(pretty), JSON.parse(body));
  assert.equal(prettyJson('{"short": 1}'), null); // under the minimum: reads fine as it is
  assert.equal(prettyJson('x'.repeat(200)), null);
  assert.equal(prettyJson('{' + '"a":1,'.repeat(40) + '"b":'), null); // cut: not valid JSON
  assert.equal(prettyJson('"' + 'x'.repeat(200) + '"'), null); // a JSON string is not an object
  assert.equal(looksJson('[' + '1,'.repeat(60) + '1]'), true);
  assert.equal(looksJson('{' + 'x'.repeat(JSON_MIN - 3) + '}'), false);
  assert.equal(looksJson('{' + 'x'.repeat(JSON_MIN - 2) + '}'), true);
  // masking leaves the structure, so a masked line is still indented
  assert.ok(prettyJson('{"authentication":{"token":"[REDACTED]"},"user":{"email":"a@b.c","id":1,"role":"customer","note":"padding padding"}}').includes('"token": "[REDACTED]"'));
});

test('json: without a wrap only the JSON-looking lines can take more than one row', () => {
  const lines = [rec(1, 'x'.repeat(300)), rec(2, '{' + 'x'.repeat(300) + '}')];
  const prefix = heightPrefix(lines, [0, 1], 100, null, 20, 0, false);
  assert.equal(prefix[1] - prefix[0], 20); // plain text stays one row
  assert.equal(prefix[2] - prefix[1], 80); // JSON-looking: estimated over several rows
});
