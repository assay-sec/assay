// alert-panel S7 (criteria 57 to 65): the pure rules of the NOC wall and the real view, run in Node with
// the fake DOM and a fake clock. Every outside text must land as text; the wall never writes a link.
import test from 'node:test';
import assert from 'node:assert/strict';

import { installDom } from './fake-dom.mjs';
import { setStrings } from '../../src/assay/web/static/i18n.js';
import {
  CAPS, PER_GROUP, RELOAD_TIMEOUT_MS, alertLevel, fitCount, omittedHeadlines, trimFeed, capped, clockText, counterCards, criticalIds, emptyKind, feedGroups, freshCritical, keyAction, live,
  mark, relative, sortedTiles, status, tickerItems, tileView, worst, LEVELS, HOT_MS, RELOAD_MS, projectNames,
} from '../../src/assay/web/static/wall-model.js';
import { renderWall } from '../../src/assay/web/static/wall-view.js';
import { parseHash, buildHash } from '../../src/assay/web/static/router.js';

const TEMPLATES = { wl_more: '+{n} more', wl_more_projects: '+{n} more projects (worst shown first)' };
const word = (k) => (TEMPLATES[k] || k);
setStrings(new Proxy({}, {
  get: (_t, k) => (typeof k === 'string' ? word(k) : ''),
  has: () => false,
  getOwnPropertyDescriptor: (_t, k) => (typeof k === 'string' ? { value: word(k), enumerable: true, configurable: true } : undefined),
}));

const NOW = new Date('2026-11-23T12:00:00Z');
const hoursAgo = (h) => new Date(NOW.getTime() - h * 3600000).toISOString();

function payload(extra = {}) {
  return Object.assign({
    v: 1, state: 'critical', level: 'critical', stale: false,
    counters: { new: 4, malware: 1, kev: 2, epss: 1, eol: 1, projects: 2, stale_projects: 1, sources_enabled: 37, sources_failed: 0 },
    projects: [
      { ref: 'p1', n: 1, label: 'blog', level: 'ok', open: 0, stale: false },
      { ref: 'p2', n: 2, label: 'shop', level: 'critical', open: 3, stale: false },
    ],
    projects_more: 0,
    alerts: [{ id: 'a1', type: 'malware', level: 'critical', name: 'left-pad-x', version: '1.4.2', advisory: 'MAL-2026-20331', severity: 'critical', eol_date: '', ref: 'p2', created: '' }],
    alerts_more: 0,
    critical: [{ id: 'a1', ref: 'p2' }],
    feed: [{ group: 'software', source: 'Node.js', title: 'November security releases', date: '2026-11-22', products: ['nodejs'], matches: ['p2'] }],
    feed_more: 0,
    ticker: [{ title: 'CISA adds two', source: 'CISA' }],
    last_update: { at: hoursAgo(2), sources: {} },
    sources: [{ id: 'kev', name: 'KEV', group: 'exploited', ok: true }],
    settings: { show_labels: true, sound: false },
  }, extra);
}

test('wall state colours always come with a word and a symbol (criterion 58)', () => {
  for (const level of ['critical', 'attention', 'notice', 'ok', 'stale']) {
    assert.ok(LEVELS[level].key.startsWith('wl_state_') && LEVELS[level].symbol.length > 0);
  }
  assert.equal(new Set(Object.values(LEVELS).map((l) => l.symbol)).size, 5);
  assert.equal(alertLevel({ type: 'malware', severity: 'low' }), 'critical');
  assert.equal(alertLevel({ type: 'kev', severity: 'low' }), 'critical');
  assert.equal(alertLevel({ type: 'eol', severity: 'high' }), 'attention');
  assert.equal(alertLevel({ type: 'advisory', severity: 'medium' }), 'notice');
  assert.equal(worst([]), 'ok');
  assert.equal(worst(['notice', 'attention']), 'attention');
});

test('STALE replaces the state when the update is old, never done, or the last reload failed (criterion 60)', () => {
  assert.equal(status({ payload: payload(), failed: false }, NOW), 'critical');
  assert.equal(status({ payload: payload({ last_update: { at: hoursAgo(30) } }), failed: false }, NOW), 'stale');
  assert.equal(status({ payload: payload({ last_update: { at: null } }), failed: false }, NOW), 'stale');
  assert.equal(status({ payload: payload(), failed: true }, NOW), 'stale');
  assert.equal(status({ payload: payload({ stale: true }), failed: false }, NOW), 'stale');
  assert.equal(status({ payload: null, failed: true }, NOW), 'stale');
  // the local clock too: a wall left open for 25 h after a 2 h old update
  const later = new Date(NOW.getTime() + 23 * 3600000 + 60000);
  assert.equal(status({ payload: payload(), failed: false }, later), 'stale');
});

test('relative time with a fake clock', () => {
  const at = NOW.getTime();
  assert.deepEqual(relative(at - 12000, NOW), { key: 'wl_age_seconds', values: { n: 12 } });
  assert.deepEqual(relative(at - 14 * 60000, NOW), { key: 'wl_age_minutes', values: { n: 14 } });
  assert.deepEqual(relative(at - 2 * 3600000, NOW), { key: 'wl_age_hours', values: { n: 2 } });
  assert.deepEqual(relative(at - 3 * 86400000, NOW), { key: 'wl_age_days', values: { n: 3 } });
  assert.deepEqual(relative(at + 5000, NOW), { key: 'wl_age_seconds', values: { n: 0 } });
  assert.equal(relative(null, NOW).key, 'wl_age_never');
  assert.equal(clockText(new Date(2026, 10, 23, 3, 2, 5)), '03:02:05');
});

test('caps: 12 alert rows, 12 feed items, 20 ticker items, with +N more (criterion 62)', () => {
  const many = Array.from({ length: 500 }, (_, i) => ({ id: 'a' + i }));
  const c = capped(many, CAPS.alerts, 0);
  assert.equal(c.rows.length, 12);
  assert.equal(c.more, 488);
  assert.equal(capped(many.slice(0, 12), 12, 7).more, 7);
  const feed = Array.from({ length: 30 }, (_, i) => ({ group: 'servers', title: 't' + i, source: 's' }));
  // the server caps at 4 per group; the model holds the same line and counts what it cut
  const groups = feedGroups({ feed, feed_more_by_group: { servers: 3 } });
  assert.equal(groups.length, 1);
  assert.equal(groups[0].items.length, PER_GROUP);
  assert.equal(groups[0].more, 26 + 3);
  const ticker = Array.from({ length: 50 }, (_, i) => ({ title: 't' + i, source: 's', extra: 'no' }));
  const out = tickerItems({ ticker });
  assert.equal(out.length, 24);
  assert.deepEqual(Object.keys(out[0]).sort(), ['source', 'title']);
});

test('fitCount: how many blocks a box holds, at least one, Infinity when nothing is measured', () => {
  assert.equal(fitCount(300, 1000, { w: 200, h: 100, gap: 10 }), 4 * 2);
  assert.equal(fitCount(99, 1000, { w: 200, h: 100, gap: 0 }), 5);
  assert.equal(fitCount(50, 50, { w: 200, h: 100, gap: 0 }), 1);
  assert.equal(fitCount(0, 0, { w: 200, h: 100 }), Infinity);
  assert.equal(fitCount(300, 1000, null), Infinity);
  // a 1fr column whose pixel width was rounded (clientWidth is an integer) still counts as a column
  assert.equal(fitCount(100, 1180, { w: (1180 - 20) / 3, h: 100, gap: 10 }), 3);
  assert.equal(fitCount(247, 534, { w: 264.586, h: 40.16, gap: 5.184 }), 10); // seen in a browser: 2 columns, 5 rows
});

test('trimFeed keeps the count of everything it hides', () => {
  const groups = [
    { group: 'software', items: [1, 2, 3, 4], more: 2 },
    { group: 'servers', items: [1, 2], more: 0 },
    { group: 'packages', items: [1, 2, 3], more: 5 },
  ];
  const cut = trimFeed(groups, 2, 1);
  assert.deepEqual(cut.groups.map((g) => [g.group, g.items.length, g.more]), [['software', 2, 4], ['servers', 2, 0]]);
  assert.equal(cut.dropped, 8);
  const whole = trimFeed(groups, 4, 0);
  assert.equal(whole.dropped, 0);
  assert.equal(whole.groups[2].more, 5);
});

test('a reload time in the future is STALE (6 minutes ahead), 4 minutes ahead is not', () => {
  const ahead = (m) => new Date(NOW.getTime() + m * 60000).toISOString();
  const mem = (at) => ({ payload: payload({ last_update: { at } }), failed: false });
  assert.equal(status(mem(ahead(4)), NOW), 'critical');
  assert.equal(status(mem(ahead(6)), NOW), 'stale');
  assert.equal(status(mem('2027-01-01T00:00:00Z'), NOW), 'stale');
});

test('tiles: worst first, "project N" without labels, a long label is cut with the whole in the title', () => {
  const tiles = [{ ref: 'p1', n: 1, level: 'ok' }, { ref: 'p2', n: 2, level: 'critical' }, { ref: 'p3', n: 3, level: 'attention' }];
  assert.deepEqual(sortedTiles(tiles).map((t) => t.ref), ['p2', 'p3', 'p1']);
  const hidden = tileView({ ref: 'p2', n: 2, label: 'secret-billing', level: 'ok' }, false);
  assert.equal(hidden.anonymous, true);
  assert.equal(hidden.text, '');
  assert.equal(hidden.full, '');
  const long = tileView({ ref: 'p1', n: 1, label: 'x'.repeat(200), level: 'ok' }, true);
  assert.ok(long.text.length <= 40 && long.text.endsWith('…') && long.full.length === 200);
  assert.deepEqual(projectNames(['p2', 'zz'], tiles, true).map((v) => v.n), [2]);
});

test('a new malware or KEV alert is lit for 60 seconds, never on the first load (criterion 61)', () => {
  const first = payload();
  assert.deepEqual(freshCritical(null, first), []);
  const next = payload({ critical: [{ id: 'a1', ref: 'p2' }, { id: 'a9', ref: 'p1' }] });
  const fresh = freshCritical(criticalIds(first), next);
  assert.deepEqual(fresh, [{ id: 'a9', ref: 'p1' }]);
  const book = mark(new Map(), fresh, 1000);
  assert.equal(live(book, 1000 + HOT_MS - 1).ids.has('a9'), true);
  assert.equal(live(book, 1000 + HOT_MS - 1).refs.has('p1'), true);
  assert.equal(live(book, 1000 + HOT_MS).ids.size, 0);
});

test('counters, empty states and keys', () => {
  const cards = counterCards(payload());
  assert.deepEqual(cards.map((c) => c.id), ['new', 'malware', 'kev', 'epss', 'eol', 'projects', 'sources']);
  assert.equal(cards.find((c) => c.id === 'sources').n, 37);
  assert.equal(emptyKind(payload({ counters: { projects: 0 } })), 'no_projects');
  assert.equal(emptyKind(payload({ alerts: [] })), 'no_alerts');
  assert.equal(emptyKind(payload()), 'none');
  assert.equal(keyAction({ key: 'Escape' }), 'exit');
  assert.equal(keyAction({ key: 'f' }), 'fullscreen');
  assert.equal(keyAction({ key: 'f', ctrlKey: true }), null);
  assert.equal(keyAction({ key: 'x' }), null);
  assert.equal(RELOAD_MS, 60000);
});

test('the hash route #/alerts/wall', () => {
  assert.deepEqual(parseHash('#/alerts/wall'), { view: 'alerts', id: 'wall', params: {} });
  assert.equal(parseHash('#/alerts').id, null);
  assert.equal(parseHash('#/alerts/other').id, null);
  assert.equal(buildHash('alerts', 'wall', {}), '#/alerts/wall');
  assert.equal(buildHash('alerts', null, {}), '#/alerts');
});

function setup(responses, extra = {}) {
  const root = installDom();
  root.appendChild = root.appendChild.bind(root);
  let now = new Date(NOW);
  const timers = { list: [], setInterval(fn, ms) { this.list.push({ fn, ms }); return this.list.length; }, clearInterval() { this.cleared = true; } };
  const calls = [];
  const queue = Array.isArray(responses) ? responses : [responses];
  const ctx = Object.assign({
    mount: root, now: () => new Date(now), timers, reduced: false, exit: () => { ctx.exited = true; }, onLeave: (fn) => { ctx.leave = fn; },
    api: async (method, path) => {
      calls.push(method + ' ' + path);
      const next = queue.length > 1 ? queue.shift() : queue[0];
      if (next instanceof Error) throw next;
      return next;
    },
  }, extra);
  return { root, ctx, timers, calls, advance: (ms) => { now = new Date(now.getTime() + ms); }, setNow: (d) => { now = d; } };
}

const text = (el) => el.textContent;
const settle = () => new Promise((r) => setTimeout(r, 0)); // the first reload, started by renderWall

test('the wall draws every part and asks only the wall route (criteria 57, 59)', async () => {
  const s = setup(payload());
  const wall = renderWall(s.ctx);
  await settle();
  const html = text(s.root);
  for (const part of ['wl-bar', 'wl-counters', 'wl-projects', 'wl-alerts', 'wl-feed', 'wl-ticker']) {
    assert.equal(s.root.byClass(part).length, 1, part);
  }
  assert.ok(html.includes('wl_state_critical') && html.includes('✖'));
  assert.ok(html.includes('left-pad-x') && html.includes('MAL-2026-20331') && html.includes('November security releases'));
  assert.ok(html.includes('CISA adds two'));
  s.timers.list[1].fn(); // the 60 s timer asks again, without a page reload
  await settle();
  assert.deepEqual(s.calls, ['GET /api/alerts/wall', 'GET /api/alerts/wall']);
  assert.deepEqual(s.timers.list.map((t) => t.ms), [1000, 60000]);
  assert.equal(s.root.findAll((e) => e.localName === 'a').length, 0);
  assert.equal(s.root.byClass('wl-hot').length, 0);
  wall.stop();
  assert.equal(s.timers.cleared, true);
});

test('a failed reload keeps the data and shows STALE with the age (criteria 59, 60)', async () => {
  const s = setup([payload(), new Error('down')]);
  const wall = renderWall(s.ctx);
  await settle();
  s.advance(90000);
  await wall.reload();
  const bar = text(s.root.byClass('wl-bar')[0]);
  assert.ok(bar.includes('wl_state_stale') && bar.includes('⏱'));
  assert.ok(bar.includes('wl_reload_failed'));
  assert.ok(text(s.root).includes('left-pad-x'));
  assert.equal(wall.memory.failed, true);
});

test('a new KEV alert lights its row and tile, and goes out after 60 s (criterion 61)', async () => {
  const second = payload({
    alerts: [{ id: 'a9', type: 'kev', level: 'critical', name: 'django', version: '4.2.1', advisory: 'CVE-2026-1111', severity: 'high', eol_date: '', ref: 'p1', created: '' }, ...payload().alerts],
    critical: [{ id: 'a1', ref: 'p2' }, { id: 'a9', ref: 'p1' }],
  });
  const s = setup([payload(), second]);
  const wall = renderWall(s.ctx);
  await settle();
  assert.equal(s.root.byClass('wl-hot').length, 0);
  s.advance(60000);
  await wall.reload();
  assert.equal(s.root.byClass('wl-hot').length, 2); // one row and one tile
  s.advance(HOT_MS + 1000);
  wall.tick();
  assert.equal(s.root.byClass('wl-hot').length, 0);
});

test('hostile text lands as text: markup, bidi marks and a 200-char label', async () => {
  const evil = '<img src=x onerror=alert(1)>‮gpj.exe';
  const p = payload({
    projects: [{ ref: 'p1', n: 1, label: 'L'.repeat(200), level: 'attention', open: 1, stale: false }, { ref: 'p2', n: 2, label: evil, level: 'ok', open: 0, stale: true }],
    feed: [{ group: 'packages', source: evil, title: evil, date: '2026-11-22', products: [evil], matches: ['p2'] }],
    ticker: [{ title: evil, source: evil }],
  });
  const s = setup(p);
  const wall = renderWall(s.ctx);
  await settle();
  assert.equal(s.root.findAll((e) => e.localName === 'img').length, 0);
  assert.ok(text(s.root).includes(evil));
  const tile = s.root.byClass('wl-tile')[0];
  assert.equal(tile.getAttribute('title').length, 200);
  assert.ok(text(tile.byClass('wl-tile-name')[0]).length <= 40);
});

test('labels hidden: the wall says "project N" and never the label (criterion 65)', async () => {
  const p = payload({
    projects: [{ ref: 'p1', n: 1, label: '', level: 'ok', open: 0, stale: false }, { ref: 'p2', n: 2, label: '', level: 'critical', open: 3, stale: false }],
    settings: { show_labels: false, sound: false },
  });
  const s = setup(p);
  const wall = renderWall(s.ctx);
  await settle();
  assert.ok(text(s.root).includes('wl_project_n'));
  assert.equal(s.root.byClass('wl-tile').every((t) => t.getAttribute('title') === null), true);
});

test('empty states: no project shows the scan hint, no alert shows "nothing new"', async () => {
  let s = setup(payload({ counters: { projects: 0 }, projects: [], alerts: [], critical: [], feed: [], ticker: [], level: 'ok' }));
  let wall = renderWall(s.ctx);
  await settle();
  assert.ok(text(s.root).includes('assay scan .'));
  s = setup(payload({ alerts: [], critical: [], level: 'ok' }));
  wall = renderWall(s.ctx);
  await settle();
  assert.ok(text(s.root).includes('wl_nothing_new') && text(s.root).includes('wl_state_ok'));
});

test('reduced motion shows the headlines once, as a static list', async () => {
  const p = payload({ ticker: [{ title: 'one', source: 's' }, { title: 'two', source: 's' }] });
  let s = setup(p, { reduced: true });
  let wall = renderWall(s.ctx);
  await settle();
  assert.equal(s.root.byClass('wl-headline').length, 2);
  assert.ok(s.root.children[0].classes().includes('wl-still'));
  s = setup(p, { reduced: false });
  wall = renderWall(s.ctx);
  await settle();
  assert.equal(s.root.byClass('wl-headline').length, 4);
});

test('Esc exits, f asks for full screen and a denial is no error', async () => {
  const s = setup(payload());
  let handler = null;
  document.addEventListener = (type, fn) => { if (type === 'keydown') handler = fn; };
  document.removeEventListener = () => {};
  document.documentElement = { requestFullscreen: () => Promise.reject(new Error('denied')), getAttribute: () => 'dark', setAttribute() {} };
  const wall = renderWall(s.ctx);
  await settle();
  handler({ key: 'f', preventDefault() {} });
  await new Promise((r) => setTimeout(r, 5));
  assert.equal(s.ctx.exited, undefined);
  handler({ key: 'Escape', preventDefault() {} });
  assert.equal(s.ctx.exited, true);
  const exitBtn = s.root.byClass('wl-btn').pop();
  s.ctx.exited = false;
  exitBtn.click();
  assert.equal(s.ctx.exited, true);
});

test('the sound button shows only when the config allows it', async () => {
  let s = setup(payload());
  let wall = renderWall(s.ctx);
  await settle();
  assert.equal(s.root.byClass('wl-btn')[0].hidden, true);
  s = setup(payload({ settings: { show_labels: true, sound: true } }));
  wall = renderWall(s.ctx);
  await settle();
  assert.equal(s.root.byClass('wl-btn')[0].hidden, false);
});

const tilesOf = (n) => Array.from({ length: n }, (_, i) => ({ ref: 'p' + (i + 1), n: i + 1, label: 'proj' + (i + 1), level: i === 0 ? 'critical' : 'ok', open: 0, stale: false }));

test('tiles: what the screen cannot hold is counted, worst first, never clipped silently', async () => {
  const p = payload({ projects: tilesOf(40), projects_more: 5, counters: { projects: 45 } });
  const s = setup(p, { measure: { fit: () => 12, over: () => false } });
  renderWall(s.ctx);
  await settle();
  assert.equal(s.root.byClass('wl-tile').length, 12);
  assert.equal(s.root.byClass('wl-tile')[0].classes().includes('wl-lv-critical'), true);
  assert.ok(text(s.root.byClass('wl-more-projects')[0]).includes('+33 more projects (worst shown first)'));
  const all = setup(p, { measure: { fit: () => Infinity, over: () => false } });
  renderWall(all.ctx);
  await settle();
  assert.equal(all.root.byClass('wl-tile').length, 40);
  assert.ok(text(all.root.byClass('wl-more-projects')[0]).includes('+5 more projects'));
  const few = setup(payload(), { measure: { fit: () => Infinity, over: () => false } });
  renderWall(few.ctx);
  await settle();
  assert.equal(few.root.byClass('wl-more-projects').length, 0);
});

test('a box that still overflows loses rows one by one and says how many', async () => {
  const many = Array.from({ length: 12 }, (_, i) => ({ id: 'a' + i, type: 'advisory', level: 'attention', name: 'n' + i, version: '1', advisory: 'CVE-2026-' + (1000 + i), severity: 'high', eol_date: '', ref: 'p1', created: '' }));
  let kept = 0;
  const measure = { fit: () => Infinity, over: (box) => box.classes().includes('wl-rows') && box.children.length > 7 };
  const s = setup(payload({ alerts: many, alerts_more: 3 }), { measure });
  renderWall(s.ctx);
  await settle();
  kept = s.root.byClass('wl-row').length;
  assert.equal(kept, 7);
  assert.ok(text(s.root.byClass('wl-alerts')[0]).includes('+8 more'));
});

test('every feed group has its own "+N more" and the group heading is on every group', async () => {
  const feed = [];
  for (const g of ['software', 'exploited', 'packages']) for (let i = 0; i < 4; i += 1) feed.push({ group: g, source: 'S', title: g + i, date: '2026-11-22', products: [], matches: [] });
  const p = payload({ feed, feed_more_by_group: { exploited: 9, packages: 2 } });
  const s = setup(p, { measure: { fit: () => Infinity, over: () => false } });
  renderWall(s.ctx);
  await settle();
  assert.equal(s.root.byClass('wl-group-h').length, 3);
  assert.deepEqual(s.root.byClass('wl-group-more').map(text), ['+2 more', '+9 more']);
  // the box is too small for four: the cut shows fewer items and counts them
  const small = setup(p, { measure: { fit: () => Infinity, over: (box) => box.classes().includes('wl-groups') && s2count(box) > 6 } });
  function s2count(box) { return box.byClass('wl-item').length; }
  renderWall(small.ctx);
  await settle();
  assert.equal(small.root.byClass('wl-item').length, 6);
  assert.deepEqual(small.root.byClass('wl-group-more').map(text), ['+2 more', '+4 more', '+11 more']);
});

test('a hung reload is aborted after 20 s and the next reload runs; STALE recovers on success', async () => {
  const s = setup(payload());
  const fired = [];
  s.timers.setTimeout = (fn, ms) => { fired.push({ fn, ms }); return fired.length; };
  s.timers.clearTimeout = () => {};
  let aborted = null;
  let hang = true;
  s.ctx.api = (method, path, body, signal) => {
    s.calls.push(method + ' ' + path);
    if (!hang) return Promise.resolve(payload());
    aborted = signal;
    return new Promise(() => {});
  };
  const wall = renderWall(s.ctx);
  await settle();
  assert.equal(fired[0].ms, RELOAD_TIMEOUT_MS);
  assert.equal(RELOAD_TIMEOUT_MS, 20000);
  await wall.reload(); // busy: no second request while the first is in flight
  assert.equal(s.calls.length, 1);
  fired[0].fn();
  await settle();
  assert.equal(aborted.aborted, true);
  assert.equal(wall.memory.failed, true);
  hang = false;
  await wall.reload();
  assert.equal(s.calls.length, 2);
  assert.equal(wall.memory.failed, false);
});

test('one audio context is made on the first beep, reused, and closed on exit', async () => {
  let made = 0;
  let closed = 0;
  globalThis.AudioContext = class {
    constructor() { made += 1; this.currentTime = 0; this.destination = {}; this.state = 'running'; }
    createOscillator() { return { frequency: {}, connect() {}, start() {}, stop() {} }; }
    createGain() { return { gain: {}, connect() {} }; }
    close() { closed += 1; }
  };
  try {
    const s = setup(payload({ settings: { show_labels: true, sound: true } }));
    const wall = renderWall(s.ctx);
    await settle();
    assert.equal(made, 0); // nothing before the click
    const btn = s.root.byClass('wl-btn')[0];
    btn.click();
    btn.click();
    btn.click();
    assert.equal(made, 1);
    wall.stop();
    assert.equal(closed, 1);
  } finally {
    delete globalThis.AudioContext;
  }
});

test('the shell is told to set its paths aside while the wall shows and to restore them on exit', async () => {
  const calls = [];
  const s = setup(payload(), { aside: (on) => calls.push(on) });
  const wall = renderWall(s.ctx);
  await settle();
  assert.deepEqual(calls, [true]);
  wall.stop();
  assert.deepEqual(calls, [true, false]);
});

test('reduced motion lists only the headlines the feed omits, in a still two-line strip', async () => {
  const p = payload({
    feed: [{ group: 'software', source: 'S', title: 'in the feed', date: '', products: [], matches: [] }],
    ticker: [{ title: 'in the feed', source: 'S' }, { title: 'only here', source: 'T' }],
  });
  let s = setup(p, { reduced: true });
  renderWall(s.ctx);
  await settle();
  assert.deepEqual(s.root.byClass('wl-headline').map((e) => text(e)), ['Tonly here']);
  assert.equal(s.root.byClass('wl-static').length, 1);
  assert.deepEqual(omittedHeadlines(p).map((i) => i.title), ['only here']);
  s = setup(payload({ ticker: [{ title: 'November security releases', source: 'S' }] }), { reduced: true });
  renderWall(s.ctx);
  await settle();
  assert.ok(text(s.root).includes('wl_ticker_in_feed'));
});
