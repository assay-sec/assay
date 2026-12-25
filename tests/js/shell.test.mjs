// web-redesign S1 (checks C6, C7, C9, C11, C12, C13, C14, C15, C16, C17, C19): the pure rules of the
// shell, proved in Node. Values come from the plan's criteria.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';

import { setStrings } from '../../src/assay/web/static/i18n.js';
import {
  effectiveNavMode, handleShortcut, loadNav, NAV_ITEMS, navMode, newShortcutState, nextTheme,
  paletteKeyLabel, readTheme, resolveTheme, runPickerLabel, saveNav, shortCommit, targetName,
  THEME_KEY, targetTitle, writeTheme,
} from '../../src/assay/web/static/shell-model.js';
import {
  buildHash, loadPhase, parseHash, resolveRun,
} from '../../src/assay/web/static/router.js';
import {
  buildGroups, flatten, moveSelection, searchPalette,
} from '../../src/assay/web/static/palette-model.js';
import { icon, ICONS, mark, REQUIRED } from '../../src/assay/web/static/icons.js';

function memoryStorage(initial = {}) {
  const data = { ...initial };
  return {
    getItem: (k) => (k in data ? data[k] : null),
    setItem: (k, v) => { data[k] = String(v); },
    data,
  };
}
const broken = {
  getItem() { throw new Error('denied'); },
  setItem() { throw new Error('denied'); },
};

setStrings({
  picker_row: '{date} · {n} findings · gate {gate}',
  gate_passed: 'passed', gate_failed: 'failed', gate_incomplete: 'incomplete',
});

test('theme default light and toggle', () => {
  assert.equal(resolveTheme(null), 'light');
  assert.equal(resolveTheme(''), 'light');
  assert.equal(resolveTheme('dark'), 'dark');
  assert.equal(nextTheme('light'), 'dark');
  assert.equal(nextTheme(null), 'dark');
  const store = memoryStorage();
  assert.equal(readTheme(store), 'light'); // first visit
  assert.equal(writeTheme(store, nextTheme(readTheme(store))), true);
  assert.equal(store.data[THEME_KEY], 'dark');
  assert.equal(readTheme(store), 'dark');
});

test('theme.js applies light before first paint and honours a saved dark', () => {
  const source = fs.readFileSync(new URL('../../src/assay/web/static/theme.js', import.meta.url), 'utf8');
  const run = (storage) => {
    const attrs = {};
    const ctx = {
      window: { localStorage: storage },
      document: { documentElement: { setAttribute: (k, v) => { attrs[k] = v; } } },
    };
    vm.runInNewContext(source, ctx);
    return attrs['data-theme'];
  };
  assert.equal(run(memoryStorage()), 'light');
  assert.equal(run(memoryStorage({ [THEME_KEY]: 'dark' })), 'dark');
  assert.equal(run(broken), 'light');
});

test('theme storage throws', () => {
  assert.equal(readTheme(broken), 'light');
  assert.equal(readTheme(null), 'light');
  assert.equal(writeTheme(broken, 'dark'), false);
  assert.deepEqual(loadNav(broken), { collapsed: false });
  assert.deepEqual(loadNav(null), { collapsed: false });
  assert.equal(saveNav(broken, { collapsed: true }), false);
  const store = memoryStorage();
  saveNav(store, { collapsed: true });
  assert.deepEqual(loadNav(store), { collapsed: true });
});

test('palette key label', () => {
  assert.equal(paletteKeyLabel('MacIntel'), '⌘K');
  assert.equal(paletteKeyLabel('Win32'), 'Ctrl K');
  assert.equal(paletteKeyLabel('Linux x86_64'), 'Ctrl K');
});

test('the tooltip of the repository name is blank while the wall hides paths', () => {
  assert.equal(targetTitle('/Users/someone/repo', false), '/Users/someone/repo');
  assert.equal(targetTitle('/Users/someone/repo', true), '');
  assert.equal(targetTitle(undefined, false), '');
});

test('target and commit', () => {
  assert.equal(targetName('/home/me/code/sample-app'), 'sample-app');
  assert.equal(targetName('/home/me/code/sample-app/'), 'sample-app');
  assert.equal(shortCommit('0123456789abcdef'), '0123456');
  assert.equal(shortCommit(null), '');
});

test('run picker label rows', () => {
  const run = { id: 'r1', date: '2026-11-19T13:54:00Z', live_total: 3, total: 5, gate: 'failed' };
  assert.equal(runPickerLabel(run), '2026-11-19 13:54 · 3 findings · gate failed');
  assert.equal(
    runPickerLabel({ id: 'r2', date: '2026-11-18T10:00:00Z', live_total: 0, gate: 'passed' }),
    '2026-11-18 10:00 · 0 findings · gate passed',
  );
});

test('nav items order', () => {
  assert.deepEqual(NAV_ITEMS.map((i) => i.id), [
    'overview', 'findings', 'attack', 'investigate', 'sast', 'secrets', 'sca', 'fixes', 'supply-chain', 'agent-config', 'containers', 'dast', 'hunt', 'runs', 'history', 'live', 'logs', 'alerts',
  ]);
  const groups = {};
  for (const item of NAV_ITEMS) (groups[item.group] = groups[item.group] || []).push(item.id);
  assert.deepEqual(Object.keys(groups), ['posture', 'sources', 'operations']);
  assert.deepEqual(groups.posture, ['overview', 'findings', 'attack', 'investigate']);
  assert.deepEqual(groups.operations, ['runs', 'history', 'live', 'logs', 'alerts']);
  assert.deepEqual(NAV_ITEMS.find((i) => i.id === 'containers').kinds, ['image', 'iac']);
});

test('nav mode breakpoints', () => {
  assert.equal(navMode(1279), 'rail');
  assert.equal(navMode(1100), 'rail');
  assert.equal(navMode(1280), 'full');
  assert.equal(navMode(1099), 'drawer');
  assert.equal(navMode(390), 'drawer');
  assert.equal(effectiveNavMode(1440, { collapsed: true }), 'rail');
  assert.equal(effectiveNavMode(1440, { collapsed: false }), 'full');
  assert.equal(effectiveNavMode(900, { collapsed: true }), 'drawer');
});

test('router parse and build hash', () => {
  assert.deepEqual(parseHash('#/sast?run=r1&sev=high'), {
    view: 'sast', id: null, params: { run: 'r1', sev: 'high' },
  });
  assert.equal(parseHash('#/zzz').view, 'overview');
  assert.equal(parseHash('').view, 'overview');
  assert.deepEqual(parseHash('#/finding/abc'), { view: 'finding', id: 'abc', params: {} });
  assert.equal(parseHash('#/finding').view, 'overview');
  // closed lists: unknown sort, dir, sev values are dropped
  const p = parseHash('#/findings?sort=bogus&dir=up&sev=high,nope&change=new&q=a%20b').params;
  assert.deepEqual(p, { sev: 'high', change: 'new', q: 'a b' });
  assert.equal(parseHash('#/findings?sort=title&dir=desc').params.dir, 'desc');
  // round trip, with encoding
  const hash = buildHash('findings', null, { run: 'a b', sev: 'high', q: 'x&y=z', sort: 'title' });
  assert.equal(hash, '#/findings?run=a%20b&sev=high&q=x%26y%3Dz&sort=title');
  assert.deepEqual(parseHash(hash).params, { run: 'a b', sev: 'high', q: 'x&y=z', sort: 'title' });
  assert.equal(buildHash('finding', 'a/b', {}), '#/finding/a%2Fb');
  assert.equal(parseHash('#/finding/a%2Fb').id, 'a/b');
  // every view round-trips
  for (const view of ['overview', 'findings', 'sast', 'secrets', 'sca', 'supply-chain', 'containers', 'dast', 'runs']) {
    assert.equal(parseHash(buildHash(view, null, {})).view, view);
  }
});

test('router missing run and no runs states', () => {
  const runs = [{ id: 'new' }, { id: 'old' }];
  assert.deepEqual(resolveRun(runs, undefined), { state: 'ok', run: runs[0] });
  assert.deepEqual(resolveRun(runs, 'old'), { state: 'ok', run: runs[1] });
  assert.deepEqual(resolveRun(runs, 'zzz'), { state: 'missing', run: null });
  assert.deepEqual(resolveRun([], 'old'), { state: 'empty', run: null });
});

test('load state skeleton 401 and retry', async () => {
  const log = [];
  const hooks = {
    skeleton: () => log.push('skeleton'),
    ready: (d) => log.push('ready:' + d),
    expired: () => log.push('expired'),
    failed: (e) => log.push('failed:' + e.message),
  };
  const later = (ms, value, fail) => () => new Promise((res, rej) => {
    setTimeout(() => (fail ? rej(value) : res(value)), ms);
  });
  await loadPhase(later(5, 'fast'), hooks, 40);
  assert.deepEqual(log.splice(0), ['ready:fast']); // under 150 ms-equivalent: no skeleton
  await loadPhase(later(120, 'slow'), hooks, 40);
  assert.deepEqual(log.splice(0), ['skeleton', 'ready:slow']);
  await loadPhase(later(1, Object.assign(new Error('x'), { status: 401 }), true), hooks, 40);
  assert.deepEqual(log.splice(0), ['expired']);
  await loadPhase(later(1, Object.assign(new Error('boom'), { status: 500 }), true), hooks, 40);
  assert.deepEqual(log.splice(0), ['failed:boom']);
  await loadPhase(later(1, new TypeError('network'), true), hooks, 40);
  assert.deepEqual(log.splice(0), ['failed:network']);
  // the retry repeats the call
  let calls = 0;
  const flaky = async () => { calls += 1; if (calls === 1) throw new Error('first'); return 'ok'; };
  await loadPhase(flaky, hooks, 40);
  await loadPhase(flaky, hooks, 40);
  assert.deepEqual(log.splice(0), ['failed:first', 'ready:ok']);
  assert.equal(calls, 2);
});

const ACTIONS = [
  { id: 'go:overview', label: 'Go to Overview' },
  { id: 'go:findings', label: 'Go to Findings' },
  { id: 'go:secrets', label: 'Go to Secrets' },
  { id: 'go:runs', label: 'Go to Runs' },
  { id: 'theme', label: 'Toggle the theme' },
];
const RUNS = [
  { id: '2026-11-19T13-54-00Z', label: '2026-11-19T13-54-00Z', search: '2026-11-19T13-54-00Z sec test' },
  ...[1, 2, 3, 4, 5, 6].map((n) => ({ id: 'run' + n, label: 'run' + n })),
];
const TITLES = { actions: 'Actions', runs: 'Runs', findings: 'Findings' };

test('palette model groups and empty', () => {
  const empty = buildGroups({ query: '', actions: ACTIONS, runs: RUNS }, TITLES);
  assert.deepEqual(empty.map((g) => g.id), ['actions', 'runs']);
  assert.equal(empty[0].items.length, 5); // every action
  assert.equal(empty[1].items.length, 5); // the 5 newest runs
  assert.deepEqual(empty[1].items.map((r) => r.id), RUNS.slice(0, 5).map((r) => r.id));
  const sec = buildGroups({ query: 'sec', actions: ACTIONS, runs: RUNS }, TITLES);
  assert.deepEqual(sec[0].items.map((a) => a.label), ['Go to Secrets']);
  assert.equal(sec[1].items[0].id, '2026-11-19T13-54-00Z');
  assert.deepEqual(buildGroups({ query: 'zzzz', actions: ACTIONS, runs: RUNS }, TITLES), []);
  assert.equal(flatten(empty).length, 10);
  assert.equal(moveSelection(0, 3, 'ArrowUp'), 0);
  assert.equal(moveSelection(0, 3, 'ArrowDown'), 1);
  assert.equal(moveSelection(2, 3, 'ArrowDown'), 2);
  assert.equal(moveSelection(0, 0, 'ArrowDown'), -1);
});

test('palette search rules', () => {
  const items = [
    { id: 'a', label: 'Open the secrets view' },
    { id: 'b', label: 'Secrets first' },
    { id: 'c', label: 'No match here' },
    { id: 'd', label: 'view SECRETS' },
  ];
  // every term, any order, case-insensitive
  assert.deepEqual(searchPalette(items, 'view secrets').map((i) => i.id), ['d', 'a']);
  assert.deepEqual(searchPalette(items, 'SECRETS view').map((i) => i.id), ['a', 'd']);
  // a label starting with the first term comes first
  assert.deepEqual(searchPalette(items, 'secrets').map((i) => i.id), ['b', 'a', 'd']);
  assert.deepEqual(searchPalette(items, 'secrets nothing'), []);
  // at most 8 per group
  const many = Array.from({ length: 20 }, (_, i) => ({ id: 'x' + i, label: 'item ' + i }));
  assert.equal(searchPalette(many, 'item').length, 8);
  assert.equal(searchPalette(many, '').length, 8);
});

test('shortcuts model', () => {
  const s = newShortcutState();
  const key = (k, extra = {}) => handleShortcut(s, { key: k, field: false, ...extra }, 1000);
  assert.equal(key('?'), 'help');
  assert.equal(key('/'), 'focus-search');
  assert.equal(key('j'), 'next');
  assert.equal(key('k'), 'prev');
  assert.equal(key('c'), 'toggle-chat');
  assert.equal(key('Enter'), 'open');
  assert.equal(key('Escape'), 'escape');
  // g then o, f, r
  for (const [second, action] of [['o', 'go-overview'], ['f', 'go-findings'], ['r', 'go-runs']]) {
    assert.equal(key('g'), null);
    assert.equal(key(second), action);
  }
  // an unknown second key resets, and a late second key does too
  key('g');
  assert.equal(key('x'), null);
  assert.equal(key('o'), null);
  handleShortcut(s, { key: 'g', field: false }, 1000);
  assert.equal(handleShortcut(s, { key: 'o', field: false }, 1000 + 5000), null);
  // one-key shortcuts are ignored in fields; the palette key is not
  for (const k of ['?', '/', 'j', 'k', 'c', 'g', 'Enter']) {
    assert.equal(handleShortcut(s, { key: k, field: true }, 1), null, k);
  }
  assert.equal(handleShortcut(s, { key: 'k', metaKey: true, field: true }, 1), 'palette');
  assert.equal(handleShortcut(s, { key: 'K', ctrlKey: true, field: false }, 1), 'palette');
  assert.equal(handleShortcut(s, { key: 'Escape', field: true }, 1), 'escape');
  // other modifier chords are not shortcuts
  assert.equal(handleShortcut(s, { key: 'j', ctrlKey: true, field: false }, 1), null);
});

// a tiny document: just enough for createElementNS / setAttribute / appendChild
function fakeDoc() {
  const make = (tag) => ({
    tag, attrs: {}, children: [],
    setAttribute(k, v) { this.attrs[k] = v; },
    appendChild(c) { this.children.push(c); return c; },
  });
  const calls = [];
  return { calls, createElementNS: (ns, tag) => { calls.push([ns, tag]); return make(tag); } };
}

test('icons whitelist of 16', () => {
  assert.equal(REQUIRED.length, 16);
  const allowed = new Set(['svg', 'g', 'path', 'line', 'rect', 'circle', 'text', 'title', 'desc']);
  for (const name of REQUIRED) {
    assert.ok(Object.prototype.hasOwnProperty.call(ICONS, name), name);
    const doc = fakeDoc();
    const svg = icon(name, {}, doc);
    assert.equal(svg.attrs.stroke, 'currentColor', name);
    assert.equal(svg.attrs['aria-hidden'], 'true', name);
    assert.equal(svg.attrs.width, '16', name);
    assert.ok(svg.children.length >= 1, name);
    for (const [ns, tag] of doc.calls) {
      assert.equal(ns, 'http://www.w3.org/2000/svg');
      assert.ok(allowed.has(tag), tag);
    }
    for (const el of svg.children) for (const k of Object.keys(el.attrs)) {
      assert.ok(!['style', 'href', 'src'].includes(k), k);
    }
  }
  assert.equal(icon('nope', {}, fakeDoc()), null);
  assert.equal(icon('menu', { decorative: false }, fakeDoc()).attrs['aria-hidden'], undefined);
  assert.equal(icon('menu', { size: 24 }, fakeDoc()).attrs.width, '24');
  const m = mark(22, fakeDoc());
  assert.equal(m.attrs.class, 'mark');
  assert.equal(m.children.length, 3);
});
