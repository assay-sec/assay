// findings-history S2 and S3: the pure rules and the real History view, run in Node with the fake
// DOM. Values come from the plan's criteria. Every text from a run must land as text.
import test from 'node:test';
import assert from 'node:assert/strict';

import { installDom } from './fake-dom.mjs';
import { setStrings } from '../../src/assay/web/static/i18n.js';
import {
  badgesOf, deltaCells, filterFindings, historyNotes, presenceCells, ROW_CAP, runsNewestFirst,
  statusCounts, visibleRows,
} from '../../src/assay/web/static/history-model.js';
import { buildHash, loadPhase, parseHash } from '../../src/assay/web/static/router.js';
import { renderHistory } from '../../src/assay/web/static/history-view.js';

setStrings(new Proxy({}, { get: (_t, k) => (typeof k === 'string' ? k : '') , has: () => false }));

const COUNTS = { critical: 0, high: 2, medium: 0, low: 1, info: 0 };

function run(id, extra = {}) {
  return Object.assign({
    id, date: id.replace(/-(\d\d)-(\d\d)Z$/, ':$1:$2Z').replace(/T(\d\d)-/, 'T$1:'), commit: 'abcdef123456',
    gate: 'failed', total: 3, counts: COUNTS, suppressed: 1, noise: 0, rejected: 2,
    delta: { base: 'x', new: 2, fixed: 1, persistent: 4, unverified: 0, severity_up: 0, severity_down: 0 },
  }, extra);
}

function history(runs, extra = {}) {
  return Object.assign({ runs, findings: [], truncated: false, skipped_scoped: 0, unreadable: 0 }, extra);
}

function draw(h, ctxExtra = {}) {
  const root = installDom();
  const calls = [];
  renderHistory(Object.assign({ el: root, history: h, params: {}, go: (v, p) => calls.push([v, p]) }, ctxExtra));
  return { root, calls };
}

test('history model: newest first, deltas, notes', () => {
  const a = run('2026-11-18T10-00-00Z', { delta: null });
  const b = run('2026-11-19T10-00-00Z');
  assert.deepEqual(runsNewestFirst([a, b]).map((r) => r.id), [b.id, a.id]);
  assert.equal(deltaCells(a), null);
  assert.deepEqual(deltaCells(b), { new: 2, fixed: 1, persistent: 4, unverified: 0 });
  assert.deepEqual(historyNotes(history([a, b], { truncated: true, skipped_scoped: 2, unreadable: 1 })), [
    { key: 'hist_trunc', n: 2 }, { key: 'hist_scoped', n: 2 }, { key: 'hist_unreadable_one', n: 1 },
  ]);
  assert.deepEqual(historyNotes(history([a])), []);
});

test('history view: one row per run, newest first, with the delta cells', () => {
  const a = run('2026-11-18T10-00-00Z', { delta: null });
  const b = run('2026-11-19T10-00-00Z', { delta: { base: 'x', new: 2, fixed: 1, persistent: 4, unverified: 3 } });
  const { root } = draw(history([a, b]));
  const rows = root.byClass('hist-table')[0].byTag('tbody')[0].byTag('tr');
  assert.equal(rows.length, 2);
  const cells = (tr) => tr.byTag('td').map((td) => td.textContent);
  const newest = cells(rows[0]);
  assert.match(newest[0], /^2026-11-19/);
  assert.deepEqual(newest.slice(3, 7), ['2', '1', '4', '3']);
  assert.deepEqual(cells(rows[1]).slice(3, 7), ['–', '–', '–', '–']);
  assert.equal(cells(rows[1])[7], '1'); // suppressed
  assert.equal(cells(rows[1])[9], '2'); // rejected
});

test('history view: two runs draw the severity chart, one run only the note and its table', () => {
  const a = run('2026-11-18T10-00-00Z', { delta: null });
  const b = run('2026-11-19T10-00-00Z');
  assert.equal(draw(history([a, b])).root.byClass('chart-card').length, 1);
  const one = draw(history([a])).root;
  assert.match(one.textContent, /trends_need_two/);
  assert.equal(one.byTag('table').length >= 2, true);
});

test('history view: a click on a run opens its overview', () => {
  const a = run('2026-11-18T10-00-00Z', { delta: null });
  const { root, calls } = draw(history([a]));
  root.byClass('link-btn')[0].click();
  assert.deepEqual(calls, [['overview', { run: a.id }]]);
});

test('history view: no run shows the notice, a cut window says so', () => {
  assert.match(draw(history([])).root.textContent, /no_runs_yet/);
  const a = run('2026-11-18T10-00-00Z', { delta: null });
  const text = draw(history([a], { truncated: true, skipped_scoped: 1, unreadable: 2 })).root.textContent;
  assert.match(text, /hist_trunc/);
  assert.match(text, /hist_scoped/);
  assert.match(text, /hist_unreadable/);
});

// ---- S3: the findings table -------------------------------------------------------------------

function finding(n, extra = {}) {
  return Object.assign({
    id: String(n).padStart(16, '0'), title: 'title ' + n, kind: 'sast', severity: 'high', where: 'src/f' + n + '.py:1',
    first_seen: '2026-11-18T10-00-00Z', last_seen: '2026-11-19T10-00-00Z', runs_present: 2, presence: '11',
    status: 'open', reappeared: false, suppression: null, noise: null, before_window: false,
  }, extra);
}

const A = run('2026-11-18T10-00-00Z', { delta: null });
const B = run('2026-11-19T10-00-00Z');

function bodyRows(root) {
  return root.byClass('hist-findings')[0].byTag('tbody')[0].byTag('tr');
}

test('findings model: counts cover every finding, the filter keeps the order', () => {
  const list = [finding(1), finding(2, { status: 'fixed' }), finding(3, { status: 'unverified' }),
    finding(4, { status: 'rejected' }), finding(5)];
  assert.deepEqual(statusCounts(list), { all: 5, open: 2, fixed: 1, unverified: 1, rejected: 1 });
  assert.deepEqual(filterFindings(list, 'open').map((f) => f.id), [list[0].id, list[4].id]);
  assert.equal(filterFindings(list, 'all').length, 5);
  assert.equal(filterFindings(list, 'bogus').length, 5);
  assert.deepEqual(presenceCells('1101'), [true, true, false, true]);
});

test('findings model: a badge for each thing a finding carries', () => {
  assert.deepEqual(badgesOf(finding(1)), []);
  assert.deepEqual(badgesOf(finding(1, {
    suppression: { status: 'accepted', state: 'active' }, noise: 'likely_noise', status: 'rejected',
    reappeared: true, before_window: true,
  })), ['suppressed', 'noise', 'rejected', 'reappeared', 'before']);
  assert.deepEqual(badgesOf(finding(1, { suppression: { status: 'accepted', state: 'expired' } })), ['expired']);
  assert.deepEqual(badgesOf(finding(1, { noise: 'needs_review' })), []);
});

test('findings view: every finding is listed with first and last seen and runs', () => {
  const list = [finding(1), finding(2, { status: 'fixed', runs_present: 1, presence: '10', last_seen: A.id })];
  const { root } = draw(history([A, B], { findings: list }));
  const rows = bodyRows(root);
  assert.equal(rows.length, 2);
  const cells = rows[1].byTag('td').map((td) => td.textContent);
  assert.match(cells[0], /hist_status_fixed/);
  assert.match(cells[4], /^2026-11-18/);
  assert.match(cells[5], /^2026-11-18/);
  assert.match(cells[6], /hist_runs_of/);
  assert.equal(rows[1].byClass('pres')[0].byTag('i').length, 2);
});

test('findings view: suppressed, noise, rejected, reappeared and older rows carry badges', () => {
  const f = finding(1, {
    suppression: { status: 'accepted', state: 'active' }, noise: 'likely_noise', status: 'rejected',
    reappeared: true, before_window: true,
  });
  const { root } = draw(history([A, B], { findings: [f] }));
  assert.deepEqual(bodyRows(root)[0].byClass('hist-badge').map((b) => b.textContent), [
    'hist_b_suppressed', 'hist_b_noise', 'hist_b_rejected', 'hist_b_reappeared', 'hist_b_before',
  ]);
});

test('findings view: a hostile title or path is text, never markup or a link', () => {
  const evil = '<img src=x onerror=alert(1)>';
  const f = finding(1, { title: evil, where: '<script>alert(1)</script>' });
  const { root } = draw(history([A, B], { findings: [f] }));
  const row = bodyRows(root)[0];
  assert.equal(row.byClass('link-btn')[0].textContent, evil);
  assert.equal(row.findAll((el) => ['img', 'script', 'a'].includes(el.localName)).length, 0);
  assert.equal(row.findAll((el) => el.attrs.has('href') || el.attrs.has('src') || el.attrs.has('onerror')).length, 0);
  assert.match(row.textContent, /<script>alert\(1\)<\/script>/);
});

test('findings view: a status pill filters, its count stays, the choice goes to the params', () => {
  const list = [finding(1), finding(2, { status: 'fixed' }), finding(3)];
  const saved = [];
  const { root } = draw(history([A, B], { findings: list }), { setParams: (p) => saved.push(p) });
  assert.equal(bodyRows(root).length, 3);
  const pill = (key) => root.byClass('pill-btn').find((b) => b.dataset.pill === key);
  pill('fixed').click();
  assert.equal(bodyRows(root).length, 1);
  assert.deepEqual(saved, [{ status: 'fixed' }]);
  assert.equal(pill('all').byClass('pill-n')[0].textContent, '3');
  assert.equal(pill('open').byClass('pill-n')[0].textContent, '2');
  assert.equal(pill('fixed').getAttribute('aria-pressed'), 'true');
  pill('all').click();
  assert.equal(bodyRows(root).length, 3);
  assert.deepEqual(saved[1], {});
});

test('findings view: the status of the hash is the starting filter', () => {
  const list = [finding(1), finding(2, { status: 'rejected' })];
  const { root } = draw(history([A, B], { findings: list }), { params: { status: 'rejected' } });
  assert.equal(bodyRows(root).length, 1);
});

test('findings view: a filter with no match says so and Show all brings everything back', () => {
  const { root } = draw(history([A, B], { findings: [finding(1)] }), { params: { status: 'fixed' } });
  assert.equal(root.byClass('hist-findings').length, 0);
  assert.match(root.textContent, /hist_filter_empty/);
  root.byClass('hist-empty')[0].byTag('button')[0].click();
  assert.equal(bodyRows(root).length, 1);
});

test('findings view: a click on the title opens the finding in the last run it was in', () => {
  const { root, calls } = draw(history([A, B], { findings: [finding(7, { last_seen: A.id })] }));
  bodyRows(root)[0].byClass('link-btn')[0].click();
  assert.deepEqual(calls, [['finding', { id: '0000000000000007', run: A.id }]]);
});

test('findings view: no finding at all says so', () => {
  assert.match(draw(history([A, B])).root.textContent, /hist_none/);
});

test('router: the status filter is a closed value in the hash', () => {
  assert.equal(parseHash('#/history?status=fixed').view, 'history');
  assert.equal(parseHash('#/history?status=fixed').params.status, 'fixed');
  assert.equal(parseHash('#/history?status=bogus').params.status, undefined);
  assert.equal(buildHash('history', null, { status: 'open' }), '#/history?status=open');
});

// ---- the fix pass of the review (P1, P3-P10) ---------------------------------------------------

test('findings view: a moved finding opens the page of the id it has in the last run (P1)', () => {
  const moved = finding(1, { last_id: '0000000000000009', last_seen: B.id });
  const { root, calls } = draw(history([A, B], { findings: [moved] }));
  bodyRows(root)[0].byClass('link-btn')[0].click();
  assert.deepEqual(calls, [['finding', { id: '0000000000000009', run: B.id }]]);
});

test('history notes: singular keys and the findings a run could not read (P5, P10)', () => {
  const a = run('2026-11-18T10-00-00Z', { delta: null, skipped_findings: 3 });
  const b = run('2026-11-19T10-00-00Z', { skipped_findings: 1 });
  const notes = historyNotes(history([a, b], { truncated: true, skipped_scoped: 1 }));
  assert.deepEqual(notes.map((n) => n.key), ['hist_trunc', 'hist_scoped_one', 'hist_skipped', 'hist_skipped_one']);
  assert.equal(notes[2].n, 3);
  assert.match(draw(history([a, b])).root.textContent, /hist_skipped/);
});

test('history view: the counts say they include suppressed findings (P6)', () => {
  const { root } = draw(history([run('2026-11-18T10-00-00Z', { delta: null, suppressed: 2 })]));
  assert.match(root.textContent, /hist_counts_hint/);
  assert.match(root.textContent, /hist_incl_suppressed/);
});

test('findings view: only the first rows are drawn, with Show all, and the filters see every finding (P8)', () => {
  const total = ROW_CAP + 25;
  const list = Array.from({ length: total }, (_x, i) => finding(i + 1, i % 2 ? { status: 'fixed' } : {}));
  assert.equal(visibleRows(list, false).length, ROW_CAP);
  assert.equal(visibleRows(list, true).length, total);
  assert.equal(visibleRows(list.slice(0, 5), false).length, 5);
  const { root } = draw(history([A, B], { findings: list }));
  assert.equal(bodyRows(root).length, ROW_CAP);
  assert.match(root.textContent, /hist_showing/);
  const pill = (key) => root.byClass('pill-btn').find((b) => b.dataset.pill === key);
  assert.equal(pill('all').byClass('pill-n')[0].textContent, String(total));
  root.byClass('hist-more')[0].byTag('button')[0].click();
  assert.equal(bodyRows(root).length, total);
  assert.equal(root.byClass('hist-more').length, 0);
});

test('history load: skeleton while slow, an error with Retry that asks again, then the view (P9)', async () => {
  const log = [];
  let calls = 0;
  const load = () => new Promise((res, rej) => {
    calls += 1;
    setTimeout(() => (calls === 1 ? rej(Object.assign(new Error('boom'), { status: 500 })) : res(history([A, B]))), 60);
  });
  const root = installDom();
  const hooks = {
    skeleton: () => log.push('skeleton'),
    ready: (h) => { log.push('ready'); renderHistory({ el: root, history: h, params: {}, go: () => {} }); },
    expired: () => log.push('expired'),
    failed: (e) => log.push('failed:' + e.message),
  };
  await loadPhase(load, hooks, 20);
  await loadPhase(load, hooks, 20); // the Retry button repeats the same call
  assert.deepEqual(log, ['skeleton', 'failed:boom', 'skeleton', 'ready']);
  assert.equal(calls, 2);
  assert.equal(root.byClass('hist-table').length >= 1, true);
});
