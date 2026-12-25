// alert-panel S4 (criteria 32 to 37 and 39): the pure rules of the Alerts view and the real view,
// run in Node with the fake DOM. Values come from the plan. Every text from an advisory must land
// as text, and the page never starts an update.
import test from 'node:test';
import assert from 'node:assert/strict';

import { installDom } from './fake-dom.mjs';
import { setStrings } from '../../src/assay/web/static/i18n.js';
import {
  affectedAnswer, alertAge, applyMove, counterCards, emptyKind, epssText, listQuery, moreCount, needsSeen,
  nextRow, plausibleId, updateAge, whoIsHit, UPDATE_COMMAND, linkLabel, sourceRows, typeLabelKey, happenedKey, eolFacts,
} from '../../src/assay/web/static/alerts-model.js';
import { isEndOfLifeLink } from '../../src/assay/web/static/official-link.js';
import { renderAlerts } from '../../src/assay/web/static/alerts-view.js';
import { NAV_ITEMS } from '../../src/assay/web/static/shell-model.js';
import { parseHash } from '../../src/assay/web/static/router.js';

setStrings(new Proxy({}, { get: (_t, k) => (typeof k === 'string' ? k : ''), has: () => false }));

const NOW = new Date('2026-11-23T12:00:00Z');
const KEY_A = 'shop-0123456789ab';
const KEY_B = 'blog-ba9876543210';

function alert(id, extra = {}) {
  return Object.assign({
    id, type: 'advisory', state: 'new', project: KEY_A, label: 'shop', ecosystem: 'PyPI', name: 'requests', version: '2.19.1',
    scope: 'production', direct: true, advisory: 'CVE-2018-18074', ids: ['CVE-2018-18074'], summary: 'A header leak',
    severity: 'high', fixed: '2.32.4', floating: false, modified: '2026-11-22T09:00:00+00:00', created: '2026-11-22T09:00:00+00:00',
    kev_added: null, epss: null, links: [
      { kind: 'nvd', id: 'CVE-2018-18074', url: 'https://nvd.nist.gov/vuln/detail/CVE-2018-18074' },
      { kind: 'evil', id: 'x', url: 'https://evil.example/vuln/detail/x' },
    ],
  }, extra);
}

const SOURCES = {
  osv: { at: '2026-11-23T10:00:00+00:00', ok: true, items: 12, error: '' },
  news: { at: null, ok: false, items: 0, error: '<img src=x onerror=alert(1)>' },
};
const LAST_DAY = { at: '2026-11-22T10:00:00+00:00', sources: SOURCES };
const LAST_HOURS = { at: '2026-11-23T10:00:00+00:00', sources: SOURCES };

function payload(alerts, extra = {}) {
  return Object.assign({
    v: 1, alerts, counters: { new: 3, open: 4, malware: 1, kev: 1, advisory: 1, epss: 1, action: 0, development_only: 1 },
    stale: [{ key: KEY_B, label: 'blog', days: 83, command: "assay scan '/work/blog'" }], projects: 2, total: 5,
    damaged: 0, more: 0,
    last_update: LAST_DAY,
  }, extra);
}

function tick() {
  return new Promise((resolve) => setTimeout(resolve, 0));
}

function draw(data, ctxExtra = {}) {
  const root = installDom();
  const calls = [];
  const api = async (method, path, body) => {
    calls.push([method, path, body]);
    if (ctxExtra.reply) return ctxExtra.reply(method, path, body);
    return { v: 1 };
  };
  renderAlerts(Object.assign({ el: root, alerts: data, api, now: NOW, clipboard: null }, ctxExtra, { api }));
  return { root, calls };
}

const rows = (root) => root.byClass('al-row');

test('model: five counters in order, with projects', () => {
  assert.deepEqual(counterCards(payload([])), [
    { id: 'new', n: 3 }, { id: 'malware', n: 1 }, { id: 'kev', n: 1 }, { id: 'epss', n: 1 }, { id: 'projects', n: 2 },
  ]);
  assert.deepEqual(counterCards(null).map((c) => c.n), [0, 0, 0, 0, 0]);
});

test('model: ages, last update and the empty states', () => {
  assert.deepEqual(updateAge('2026-11-22', NOW), { key: 'al_update_days', values: { n: 1 } });
  assert.deepEqual(updateAge('2026-11-23', NOW), { key: 'al_update_today', values: {} });
  assert.equal(updateAge(null, NOW).key, 'al_update_never');
  assert.deepEqual(alertAge({ modified: '2026-11-20T00:00:00Z' }, NOW), { key: 'al_age_days', values: { n: 3 } });
  assert.equal(alertAge({}, NOW).key, 'al_age_unknown');
  assert.equal(emptyKind(payload([], { projects: 0 }), { state: 'open' }), 'no_projects');
  assert.equal(emptyKind(payload([]), { state: 'open' }), 'no_alerts');
  assert.equal(emptyKind(payload([]), { state: 'dismissed' }), 'no_match');
  assert.equal(emptyKind(payload([alert('a1')]), { state: 'open' }), 'none');
});

test('model: the query keeps only closed values and a valid project key', () => {
  assert.equal(listQuery({ state: 'open' }), '');
  assert.equal(listQuery({ state: 'dismissed', project: KEY_A }), '?state=dismissed&project=' + KEY_A);
  assert.equal(listQuery({ state: 'bogus', project: '../x', type: 'nope' }), '');
});

test('model: who is hit, the move to seen and the counters after a move', () => {
  const a = alert('a1');
  const b = alert('a2', { project: KEY_B, label: 'blog', scope: 'development' });
  const other = alert('a3', { advisory: 'CVE-2024-47081', name: 'flask' });
  assert.deepEqual(whoIsHit([other, b, a], a).map((w) => w.id), ['a1', 'a2']);
  assert.equal(needsSeen(a), true);
  assert.equal(needsSeen(alert('s', { state: 'seen' })), false);
  const moved = applyMove(payload([a]), a, 'seen');
  assert.equal(moved.counters.new, 2);
  const gone = applyMove(payload([a]), a, 'dismissed');
  assert.deepEqual([gone.counters.new, gone.counters.open, gone.counters.advisory], [2, 3, 0]);
});

test('model: ids, answers, keys, more and EPSS text', () => {
  for (const ok of ['CVE-2018-18074', 'GHSA-x84v-xcm2-53pg', 'MAL-2026-20331', 'PYSEC-2021-1']) assert.equal(plausibleId(ok), true, ok);
  for (const bad of ['', 'nope', '<img src=x>', 'CVE-1']) assert.equal(plausibleId(bad), false, bad);
  assert.equal(affectedAnswer({ answered: false, advisory: 'CVE-2018-18074', affected: [] }).kind, 'unanswered');
  assert.equal(affectedAnswer(null).kind, 'unanswered');
  assert.deepEqual(affectedAnswer({ answered: true, advisory: 'X', projects_total: 4, affected: [] }), { kind: 'none', id: 'X', total: 4, rows: [] });
  const some = affectedAnswer({ answered: true, advisory: 'X', projects_total: 4, projects_affected: 2, affected: [{ project: KEY_A }] });
  assert.equal(some.kind, 'some');
  assert.equal(some.count, 2);
  assert.equal(nextRow(3, null, 'ArrowDown'), 0);
  assert.equal(nextRow(3, 2, 'ArrowDown'), 2);
  assert.equal(nextRow(3, 0, 'ArrowUp'), 0);
  assert.equal(nextRow(3, 1, 'End'), 2);
  assert.equal(nextRow(3, 1, 'x'), null);
  assert.equal(moreCount({ more: 3 }), 3);
  assert.equal(moreCount({ more: 0 }), 0);
  assert.equal(epssText({ prev: 0.08, now: 0.61 }), '0.08 -> 0.61');
  assert.equal(epssText(null), '');
});

test('criterion 32: five counters, the table in the order the server sent, the last update', () => {
  const list = [alert('a1', { type: 'malware' }), alert('a2', { type: 'kev' }), alert('a3'), alert('a4', { type: 'epss', state: 'seen' })];
  const { root } = draw(payload(list));
  assert.deepEqual(root.byClass('al-counter').map((c) => c.byClass('al-counter-n')[0].textContent), ['3', '1', '1', '1', '2']);
  assert.deepEqual(rows(root).map((r) => r.dataset.id), ['a1', 'a2', 'a3', 'a4']);
  assert.match(root.byClass('al-updated')[0].textContent, /al_update_days/);
  assert.equal(root.byClass('al-new').length, 3);
});

test('criterion 33: selecting a new alert shows its facts and moves it to seen', async () => {
  const a = alert('a1', { kev_added: '2026-11-22', epss: { prev: 0.08, now: 0.61 } });
  const sibling = alert('a2', { project: KEY_B, label: 'blog' });
  const { root, calls } = draw(payload([a, sibling]));
  assert.match(root.byClass('al-detail')[0].textContent, /al_detail_none/);
  rows(root)[0].click();
  await tick();
  assert.deepEqual(calls, [['POST', '/api/alerts/a1/state', { state: 'seen' }]]);
  const detail = root.byClass('al-detail')[0].textContent;
  assert.match(detail, /CVE-2018-18074 · requests 2\.19\.1/);
  assert.match(detail, /2\.32\.4/);
  assert.match(detail, /shop/);
  assert.match(detail, /blog/);
  assert.match(detail, /0\.08 -> 0\.61/);
  assert.equal(root.byClass('al-counter-n')[0].textContent, '2');
  assert.equal(rows(root)[0].classes().includes('al-new'), false);
  rows(root)[0].click(); // already seen: no second request
  await tick();
  assert.equal(calls.length, 1);
});

test('criterion 33: links come only from official hosts; the other becomes nothing', async () => {
  const { root } = draw(payload([alert('a1')]));
  rows(root)[0].click();
  await tick();
  const anchors = root.findAll((el) => el.localName === 'a');
  assert.equal(anchors.length, 1);
  assert.equal(anchors[0].href, 'https://nvd.nist.gov/vuln/detail/CVE-2018-18074');
  assert.equal(anchors[0].getAttribute('rel'), 'noopener noreferrer');
  assert.equal(root.findAll((el) => ['img', 'iframe', 'script'].includes(el.localName)).length, 0);
});

test('criterion 34: Dismiss asks first, then moves the alert and removes it from the list', async () => {
  const a = alert('a1');
  const { root, calls } = draw(payload([a, alert('a2', { advisory: 'CVE-2024-47081' })]));
  rows(root)[0].click();
  await tick();
  const dismiss = root.byClass('al-actions')[0].byTag('button')[0];
  dismiss.click();
  assert.equal(calls.length, 1); // only the `seen` call: nothing sent before the confirmation
  assert.match(root.byClass('al-actions')[0].textContent, /al_dismiss_confirm/);
  root.byClass('al-actions')[0].byTag('button')[1].click(); // cancel
  assert.equal(calls.length, 1);
  root.byClass('al-actions')[0].byTag('button')[0].click();
  root.byClass('al-actions')[0].byTag('button')[0].click(); // confirm
  await tick();
  assert.deepEqual(calls[1], ['POST', '/api/alerts/a1/state', { state: 'dismissed' }]);
  assert.deepEqual(rows(root).map((r) => r.dataset.id), ['a2']);
  assert.match(root.byClass('al-detail')[0].textContent, /al_detail_none/);
});

test('criterion 34: the dismissed filter asks the server for them', async () => {
  const { root, calls } = draw(payload([alert('a1')]), {
    reply: async (method, path) => (path.startsWith('/api/alerts?state=dismissed')
      ? payload([alert('a9', { state: 'dismissed' })]) : { v: 1 }),
  });
  const select = root.byClass('al-select')[0];
  select.value = 'dismissed';
  select.dispatch('change');
  await tick();
  assert.deepEqual(calls[0], ['GET', '/api/alerts?state=dismissed', undefined]);
  assert.deepEqual(rows(root).map((r) => r.dataset.id), ['a9']);
  assert.equal(root.byClass('al-actions').length, 0); // nothing selected yet
});

test('criterion 35: "Am I affected?" shows the projects, "0 of N", or the could-not-answer message', async () => {
  const answers = {
    'CVE-2018-18074': { v: 1, answered: true, advisory: 'CVE-2018-18074', projects_total: 2, projects_affected: 2,
      affected: [{ project: KEY_A, label: 'shop', name: 'requests', version: '2.19.1', scope: 'p', direct: 'd', fixed: '2.20.0' }] },
    'CVE-2099-0001': { v: 1, answered: true, advisory: 'CVE-2099-0001', projects_total: 2, projects_affected: 0, affected: [] },
    'CVE-2099-0002': { v: 1, answered: false, advisory: 'CVE-2099-0002', projects_total: 2, projects_affected: 0, affected: [] },
  };
  const { root, calls } = draw(payload([alert('a1')]), {
    reply: async (method, path) => answers[decodeURIComponent(path.split('id=')[1])],
  });
  const input = root.byTag('input')[0];
  const form = root.byTag('form')[0];
  const ask = async (id) => {
    input.value = id;
    form.dispatch('submit');
    await tick();
    return root.byClass('al-result')[0].textContent;
  };
  assert.match(await ask('CVE-2018-18074'), /al_some_affected.*requests 2\.19\.1/);
  assert.match(await ask('CVE-2099-0001'), /al_none_affected/);
  const unanswered = await ask('CVE-2099-0002');
  assert.match(unanswered, /al_not_answered/);
  assert.doesNotMatch(unanswered, /al_none_affected/);
  assert.ok(unanswered.includes(UPDATE_COMMAND));
  const before = calls.length;
  assert.match(await ask('not an id'), /al_bad_id/);
  assert.equal(calls.length, before); // nothing is sent for a wrong id
});

test('criterion 37: "Update" only shows the command; the page never posts an update', () => {
  const { root, calls } = draw(payload([alert('a1')]));
  const how = root.byClass('al-how')[0];
  assert.equal(how.hidden, true);
  const update = root.byClass('al-update')[0].byTag('button')[0];
  update.click();
  assert.equal(how.hidden, false);
  assert.ok(how.textContent.includes('assay alerts update'));
  assert.deepEqual(calls, []);
});

test('stale projects list the rescan command as text', () => {
  const { root } = draw(payload([alert('a1')]));
  const stale = root.byClass('al-stale')[0];
  assert.match(stale.textContent, /blog/);
  assert.ok(stale.textContent.includes("assay scan '/work/blog'"));
});

test('empty states: no projects shows the scan hint, no alerts shows the last update age', () => {
  const none = draw(payload([], { projects: 0, stale: [], last_update: null })).root;
  assert.match(none.textContent, /al_empty_projects_hint/);
  const quiet = draw(payload([], { stale: [], last_update: { at: '2026-11-22T12:00:00+00:00', sources: {} } })).root;
  assert.match(quiet.textContent, /al_empty_alerts/);
  assert.match(quiet.textContent, /al_update_days/);
  assert.equal(quiet.byClass('al-table').length, 0);
});

test('criterion 36: an advisory summary with markup is shown as text, never as an element', async () => {
  const evil = '<img src=x onerror=alert(1)>';
  const a = alert('a1', { summary: evil, name: '<script>alert(2)</script>', label: '<b>shop</b>', fixed: evil });
  const { root } = draw(payload([a], { stale: [{ key: KEY_B, label: evil, days: 90, command: evil }] }));
  rows(root)[0].click();
  await tick();
  assert.ok(root.textContent.includes(evil));
  assert.equal(root.findAll((el) => ['img', 'script', 'b', 'iframe'].includes(el.localName)).length, 0);
  assert.equal(root.findAll((el) => el.attrs.has('src') || el.attrs.has('onerror') || el.attrs.has('srcdoc')).length, 0);
  assert.equal(root.findAll((el) => el.localName === 'a').length, 1); // only the official NVD link
});

test('keyboard: rows are focusable, Enter selects, arrows move focus', async () => {
  const { root, calls } = draw(payload([alert('a1'), alert('a2', { advisory: 'CVE-2024-47081' })]));
  const list = rows(root);
  assert.equal(list[0].tabIndex, 0);
  list[0].dispatch('keydown', { key: 'ArrowDown' });
  assert.equal(globalThis.document.activeElement, list[1]);
  list[1].dispatch('keydown', { key: 'Enter' });
  await tick();
  assert.equal(calls[0][1], '/api/alerts/a2/state');
  for (const b of root.byTag('button')) assert.ok(b.getAttribute('type') === 'button' || b.type === 'button' || b.type === 'submit');
  for (const s of root.byTag('select')) assert.ok(s.getAttribute('aria-label'));
});

test('router and navigation know the alerts tab', () => {
  assert.equal(parseHash('#/alerts').view, 'alerts');
  assert.ok(NAV_ITEMS.some((i) => i.id === 'alerts' && i.label === 'nav_alerts'));
});

// ---- fix pass (PR #102): the real update time, the Sources strip, link labels, eol and news ----------

const AT = (iso) => ({ at: iso, sources: {} });

test('F1 model: relative age from the real timestamp with a fake clock', () => {
  assert.deepEqual(updateAge(AT('2026-11-23T10:00:00+00:00'), NOW), { key: 'al_update_hours', values: { n: 2 } });
  assert.deepEqual(updateAge(AT('2026-11-23T11:20:00+00:00'), NOW), { key: 'al_update_minutes', values: { n: 40 } });
  assert.deepEqual(updateAge(AT('2026-11-23T11:59:50+00:00'), NOW), { key: 'al_update_now', values: {} });
  assert.deepEqual(updateAge(AT('2026-11-20T12:00:00+00:00'), NOW), { key: 'al_update_days', values: { n: 3 } });
  assert.equal(updateAge(AT('2026-11-24T12:00:00+00:00'), NOW).key, 'al_update_now'); // clock skew never negative
  for (const never of [null, undefined, { at: null, sources: {} }, AT('junk'), {}]) {
    assert.equal(updateAge(never, NOW).key, 'al_update_never');
  }
  assert.deepEqual(updateAge('2026-11-22', NOW), { key: 'al_update_days', values: { n: 1 } }); // older payload shape
});

test('F1 model: the Sources strip rows, in a stable order, with the error as plain text', () => {
  const rows = sourceRows(LAST_HOURS, NOW);
  assert.deepEqual(rows.map((r) => [r.id, r.ok, r.items]), [['news', false, 0], ['osv', true, 12]]);
  assert.equal(rows[0].error, '<img src=x onerror=alert(1)>');
  assert.equal(rows[1].age.key, 'al_update_hours');
  assert.deepEqual(sourceRows(null, NOW), []);
  assert.deepEqual(sourceRows({ at: null, sources: 'x' }, NOW), []);
});

test('F1 view: relative age, the Sources strip and the error neutralised', () => {
  const { root } = draw(payload([alert('a1')], { last_update: LAST_HOURS }));
  assert.match(root.byClass('al-updated')[0].textContent, /al_update_hours/);
  const strip = root.byClass('al-sources')[0];
  assert.ok(strip);
  assert.match(strip.textContent, /al_sources_title/);
  assert.match(strip.textContent, /news/);
  assert.match(strip.textContent, /al_source_failed/);
  assert.match(strip.textContent, /al_source_ok/);
  assert.ok(strip.textContent.includes('<img src=x onerror=alert(1)>'));
  assert.equal(root.findAll((el) => ['img', 'script'].includes(el.localName)).length, 0);
  assert.equal(root.findAll((el) => el.attrs.has('onerror')).length, 0);
});

test('F1 view: before the first update it says never updated and shows the command to copy', () => {
  const { root } = draw(payload([alert('a1')], { last_update: { at: null, sources: {} } }));
  assert.match(root.byClass('al-updated')[0].textContent, /al_update_never/);
  assert.ok(root.byClass('al-code').some((c) => c.textContent === UPDATE_COMMAND));
  assert.equal(root.byClass('al-sources').length, 0);
  const none = draw(payload([alert('a1')], { last_update: null })).root;
  assert.match(none.byClass('al-updated')[0].textContent, /al_update_never/);
});

test('F3 model: link labels name the site, never only the id', () => {
  assert.equal(linkLabel({ kind: 'nvd', id: 'CVE-2018-18074' }).key, 'al_link_nvd');
  assert.equal(linkLabel({ kind: 'cve', id: 'CVE-2018-18074' }).key, 'al_link_cve');
  assert.equal(linkLabel({ kind: 'ghsa', id: 'x' }).key, 'al_link_ghsa');
  assert.equal(linkLabel({ kind: 'osv', id: 'x' }).key, 'al_link_osv');
  assert.equal(linkLabel({ kind: 'endoflife', id: 'python' }).key, 'al_link_endoflife');
  assert.equal(linkLabel({ kind: 'weird', id: 'x' }).key, 'al_link_other');
});

test('F3 view: NVD and CVE.org links are distinguishable and carry an aria-label with the id', async () => {
  const links = [
    { kind: 'nvd', id: 'CVE-2018-18074', url: 'https://nvd.nist.gov/vuln/detail/CVE-2018-18074' },
    { kind: 'cve', id: 'CVE-2018-18074', url: 'https://www.cve.org/CVERecord?id=CVE-2018-18074' },
  ];
  const { root } = draw(payload([alert('a1', { links })]));
  rows(root)[0].click();
  await tick();
  const anchors = root.findAll((el) => el.localName === 'a');
  assert.equal(anchors.length, 2);
  assert.deepEqual(anchors.map((a) => a.textContent), ['al_link_nvd', 'al_link_cve']);
  for (const a of anchors) assert.match(a.getAttribute('aria-label'), /CVE-2018-18074/);
  assert.notEqual(anchors[0].getAttribute('aria-label'), anchors[1].getAttribute('aria-label'));
});

const EOL = {
  type: 'eol', advisory: 'eol:python:3.9', ids: ['eol:python:3.9'], name: 'python', version: '3.9', severity: 'unknown', fixed: null,
  eol: { product: 'python', cycle: '3.9', eol_date: '2025-10-31', days_left: -23 },
  links: [{ kind: 'endoflife', id: 'python', url: 'https://endoflife.date/python' }],
};

test('F3 model: eol facts and type chips for known and unknown types', () => {
  assert.deepEqual(eolFacts(EOL), { product: 'python', cycle: '3.9', date: '2025-10-31', past: true, days: 23 });
  assert.deepEqual(eolFacts({ eol: { product: 'node', cycle: '18', eol_date: '2027-01-01', days_left: 40 } }),
    { product: 'node', cycle: '18', date: '2027-01-01', past: false, days: 40 });
  assert.equal(eolFacts({ eol: null }), null);
  assert.equal(eolFacts({}), null);
  assert.equal(typeLabelKey('eol'), 'al_type_eol');
  assert.equal(typeLabelKey('news'), null); // unknown: the view shows the type as text in a generic chip
  assert.equal(happenedKey({ type: 'eol' }), 'al_what_eol');
  assert.equal(happenedKey({ type: 'news' }), 'al_what_other');
});

test('F3 view: an eol alert shows product, cycle, date and days left, and the endoflife.date link', async () => {
  const { root } = draw(payload([alert('e1', EOL)]));
  const cells = rows(root)[0].textContent;
  assert.match(cells, /python/);
  assert.match(cells, /3\.9/);
  assert.notEqual(root.byClass('al-id')[0].textContent, '');
  rows(root)[0].click();
  await tick();
  const detail = root.byClass('al-detail')[0].textContent;
  assert.match(detail, /al_eol_past/);
  assert.match(detail, /2025-10-31/);
  const anchors = root.findAll((el) => el.localName === 'a');
  assert.deepEqual(anchors.map((a) => a.textContent), ['al_link_endoflife']);
  assert.match(anchors[0].getAttribute('aria-label'), /python/);
  assert.equal(anchors[0].href, 'https://endoflife.date/python');
});

test('an unknown type (news) renders as a generic chip and never crashes', async () => {
  const odd = alert('n1', { type: 'news', advisory: '', summary: '', eol: undefined, links: [], name: 'Headline', version: '' });
  const { root } = draw(payload([odd, alert('n2', { type: '<b>x</b>', advisory: 'CVE-2024-47081' })]));
  assert.equal(rows(root).length, 2);
  const chips = root.byClass('al-type-chip');
  assert.ok(chips[0].textContent.includes('news'));
  assert.ok(chips[0].classList.contains('al-chip-other'));
  assert.equal(root.findAll((el) => el.localName === 'b').length, 0);
  rows(root)[0].click();
  await tick();
  assert.match(root.byClass('al-detail')[0].textContent, /al_what_other/);
});

test('the endoflife.date anchor is built only for the closed slug shape', () => {
  assert.equal(isEndOfLifeLink({ kind: 'endoflife', id: 'python', url: 'https://endoflife.date/python' }), true);
  for (const bad of [
    { kind: 'endoflife', id: 'python', url: 'https://endoflife.date.evil.example/python' },
    { kind: 'endoflife', id: '../x', url: 'https://endoflife.date/../x' },
    { kind: 'endoflife', id: 'python', url: 'https://endoflife.date/node' },
    { kind: 'nvd', id: 'python', url: 'https://endoflife.date/python' },
  ]) assert.equal(isEndOfLifeLink(bad), false);
});
