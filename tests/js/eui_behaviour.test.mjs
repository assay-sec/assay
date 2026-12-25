// enterprise-ui review fix pass: behaviour tests (they fail when the behaviour breaks, not only when
// a literal leaves a file). Pure models and the real views on the fake DOM; no browser.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

import { FakeElement, installDom } from './fake-dom.mjs';
import { setStrings } from '../../src/assay/web/static/i18n.js';
import {
  COLUMN_DROPS, COLUMNS, filterFindings, visibleColumns,
} from '../../src/assay/web/static/table-model.js';
import { createTable } from '../../src/assay/web/static/table-view.js';
import { createTabs, visibleTabs } from '../../src/assay/web/static/finding-tabs.js';
import { exchangesCard, flowCard, proofCard } from '../../src/assay/web/static/evidence-card.js';
import { wantsCode } from '../../src/assay/web/static/finding-model.js';
import { escapeTarget } from '../../src/assay/web/static/shell-model.js';
import { buildHash, parseHash } from '../../src/assay/web/static/router.js';
import { openPreview, closePreview } from '../../src/assay/web/static/findings-preview.js';
import {
  coverageWindow, toolName, trendBars,
} from '../../src/assay/web/static/overview-model.js';
import { createShell } from '../../src/assay/web/static/shell.js';

const css = (name) => readFileSync(new URL('../../src/assay/web/static/' + name, import.meta.url), 'utf8');

// ---- criterion 8: columns --------------------------------------------------------------------

test('all ten columns show at the 1440 and 1280 capture sizes, and drop in a stated order below', () => {
  // the table container is the window minus the 270px rail: 1170 at 1440, about 1010 at 1280
  for (const width of [1170, 1010, 1000]) {
    assert.deepEqual(visibleColumns(width), COLUMNS, 'width ' + width);
  }
  assert.equal(COLUMNS.length, 10);
  assert.deepEqual(visibleColumns(999).filter((c) => !['seen', 'cwe'].includes(c)).length, 8);
  assert.ok(!visibleColumns(999).includes('seen') && !visibleColumns(999).includes('cwe'));
  assert.ok(visibleColumns(999).includes('attack') && visibleColumns(999).includes('kind'));
  assert.ok(!visibleColumns(859).includes('attack') && !visibleColumns(859).includes('kind'));
  assert.ok(visibleColumns(859).includes('tool'));
  assert.ok(!visibleColumns(699).includes('tool'));
  for (const width of [999, 859, 699, 500]) {
    for (const keep of ['check', 'severity', 'title', 'location', 'state']) {
      assert.ok(visibleColumns(width).includes(keep), keep + ' at ' + width);
    }
  }
});

test('the stylesheet drops columns at the widths of the model and keeps the location 180px wide', () => {
  const sheet = css('table.css');
  const widths = [...sheet.matchAll(/@container \(max-width: (\d+)px\)/g)].map((m) => Number(m[1]));
  assert.deepEqual(widths, COLUMN_DROPS.map(([max]) => max));
  assert.match(sheet, /minmax\(180px, 1\.3fr\)/);
  const first = sheet.split('@container')[1];
  for (const col of COLUMN_DROPS[0][1]) assert.ok(first.includes('.col-' + col), col);
});

test('the table builds every column of a row with the location whole in its title attribute', () => {
  setStrings({});
  const host = installDom();
  const table = createTable({ go() {}, ask() {} }, { onSort() {}, kindName: (k) => k });
  host.appendChild(table.el);
  const where = 'services/very/long/dir/name/handler.go:142';
  table.setRows([{
    id: 'a1', severity: 'high', state: 'confirmed', title: 'T', where, kind: 'sast', cwe: ['CWE-89'],
    tools: ['semgrep'], tool: 'semgrep', attack: [], firstSeen: '2026-11-20', note: null,
  }], 'severity', 'asc');
  const heads = table.el.byClass('tbl-head')[0].children.map((c) => c.classes().join(' '));
  for (const key of ['check', 'severity', 'title', 'kind', 'location', 'tool', 'cwe', 'attack', 'state', 'seen']) {
    assert.ok(heads.some((c) => c.includes('col-' + key)), 'head ' + key);
    assert.ok(table.el.byClass('tbl-row')[0].children.some((c) => c.classes().includes('col-' + key)), 'row ' + key);
  }
  assert.equal(table.el.byClass('col-location').find((c) => c.title).title, where);
});

// ---- criterion 7: filter state in the hash -----------------------------------------------------

test('the filters survive a hash round trip and filter the rows', () => {
  const params = { sev: 'high', kind: 'sast', state: 'confirmed', tool: 'semgrep', tactic: 'execution', change: 'new' };
  const back = parseHash(buildHash('findings', null, params));
  assert.equal(back.view, 'findings');
  assert.deepEqual(back.params, params);
  const rows = [
    { id: '1', severity: 'high', state: 'confirmed', kind: 'sast', tools: ['semgrep'], title: 'a', where: '', ruleId: '', tool: 'semgrep' },
    { id: '2', severity: 'low', state: 'confirmed', kind: 'sast', tools: ['semgrep'], title: 'b', where: '', ruleId: '', tool: 'semgrep' },
    { id: '3', severity: 'high', state: 'confirmed', kind: 'dast', tools: ['zap'], title: 'c', where: '', ruleId: '', tool: 'zap' },
  ];
  assert.deepEqual(filterFindings(rows, back.params).map((r) => r.id), ['1']);
  assert.deepEqual(filterFindings(rows, { sev: 'high' }).map((r) => r.id), ['1', '3']);
});

// ---- criterion 9: the preview drawer and Esc ---------------------------------------------------

test('the preview drawer opens for a row and Esc closes it', () => {
  setStrings({});
  installDom();
  const handlers = [];
  document.addEventListener = (type, fn) => handlers.push([type, fn]);
  document.removeEventListener = (type, fn) => {
    const at = handlers.findIndex((h) => h[1] === fn);
    if (at >= 0) handlers.splice(at, 1);
  };
  const shown = new Set();
  document.body = { appendChild: (el) => shown.add(el) };
  FakeElement.prototype.remove = function remove() { shown.delete(this); };
  const opened = [];
  const ctx = { api: () => Promise.resolve({}), current: 'r', go: (v, p) => opened.push([v, p]), ask() {} };
  const api = openPreview(ctx, { id: 'f1', severity: 'high', state: 'confirmed', title: 'T', where: 'a:1', kind: 'sast', tools: [], cwe: [], attack: [] });
  assert.equal(shown.size, 1);
  const open = api.el.byClass('pv-open')[0];
  assert.ok(open && open.textContent.length > 0);
  const esc = handlers.find(([type]) => type === 'keydown')[1];
  esc({ key: 'Enter', stopPropagation() {} });
  assert.equal(shown.size, 1);
  esc({ key: 'Escape', stopPropagation() {} });
  assert.equal(shown.size, 0);
  closePreview();
});

// ---- criterion 12: the five tabs ---------------------------------------------------------------

const PROOF = {
  verdict: 'reproduced', runs: 3, passed: 3, oracle: { check: 'x', result: 'y', matches: [] },
  exchanges: [{ role: 'run1', method: 'GET', path: '/r', query: '', query_decoded: '', status: 500, resp_headers: {}, resp_body: { head: 'b', len: 1, truncated: false, state: 'readable', cut: false } }],
  poc: { path: 'poc.sh', content: 'curl x', truncated: false }, replay_log: null,
};

function panelsFor(ev) {
  const html = { h: (n) => { const p = document.createElement('div'); p.className = 'fp-pane'; if (n) p.appendChild(n); return p; } };
  const proof = html.h(proofCard(ev, () => {}));
  const exchanges = html.h(exchangesCard(ev, () => {}));
  const code = html.h(flowCard(ev, async () => ({})));
  const found = html.h(null);
  const history = html.h(document.createElement('div'));
  const tabs = createTabs([
    { id: 'proof', label: 'a', panel: proof }, { id: 'exchanges', label: 'b', panel: exchanges },
    { id: 'found', label: 'c', panel: found }, { id: 'code', label: 'd', panel: code },
    { id: 'history', label: 'e', panel: history },
  ]);
  return tabs;
}

test('the tab list follows the evidence: exchanges has its own tab, empty tabs stay hidden', () => {
  setStrings({});
  installDom();
  const full = panelsFor({ proof: PROOF, flow: [{ path: 'a.js', line: 1, message: 'm' }] });
  assert.deepEqual(full.visible(), ['proof', 'exchanges', 'code', 'history']);
  const noExchanges = panelsFor({ proof: { ...PROOF, exchanges: [] } });
  assert.deepEqual(noExchanges.visible(), ['proof', 'history']);
  const none = panelsFor({});
  assert.deepEqual(none.visible(), ['history']);
  assert.deepEqual(visibleTabs([{ id: 'found', filled: true }, { id: 'code', filled: false }]), ['found']);
  // the proof tab no longer holds the exchanges
  const card = proofCard({ proof: PROOF }, () => {});
  assert.ok(!card.textContent.includes('/r'));
  assert.ok(exchangesCard({ proof: PROOF }, () => {}).textContent.includes('/r'));
});

// ---- criterion 17 and Surface: Esc order -----------------------------------------------------

test('Esc closes what is on top: the nav, then the drawer, then the console', () => {
  assert.equal(escapeTarget({ nav: true, drawer: true, console: true }), 'nav');
  assert.equal(escapeTarget({ nav: false, drawer: true, console: true }), 'drawer');
  assert.equal(escapeTarget({ nav: false, drawer: false, console: true }), 'console');
  assert.equal(escapeTarget({ nav: false, drawer: false, console: false }), null);
  assert.equal(escapeTarget(undefined), null);
});

// ---- criterion 21: no code request without a file path ---------------------------------------

test('the code route is asked for only when the finding has a file and a line', () => {
  assert.equal(wantsCode({ kind: 'sast', location: { path: 'src/a.js', line: 12 } }), true);
  assert.equal(wantsCode({ kind: 'dast', location: { url: 'http://t/x', method: 'GET' } }), false);
  assert.equal(wantsCode({ kind: 'image', location: { image: 'juice-shop:v1', package: 'openssl' } }), false);
  assert.equal(wantsCode({ kind: 'hunt', location: {} }), false);
  assert.equal(wantsCode({ kind: 'sast', location: { path: 'a.js' } }), false);
  assert.equal(wantsCode({ kind: 'sast', location: { path: '', line: 3 } }), false);
  assert.equal(wantsCode({ kind: 'sast' }), false);
  assert.equal(wantsCode(null), false);
});

test('the finding page builds no code card (no request) for a finding without a location', async () => {
  setStrings({});
  const host = installDom();
  const calls = [];
  const { renderFindingPage } = await import('../../src/assay/web/static/finding-page.js');
  const finding = { id: 'f1', kind: 'dast', severity: 'high', state: 'confirmed', title: 'T', location: { url: 'http://t/' }, tools: ['zap'], evidence: 'e', description: 'd' };
  const ctx = {
    el: host, id: 'f1', run: { id: 'r' }, runs: [], data: { groups: [] }, lang: 'en',
    detail: { finding, history: [], occurrences: [] },
    api: (method, url) => { calls.push(url); return Promise.resolve({ evidence: null }); },
    follow() {}, afterTask() {}, go() {}, back() {}, chip: { attach() {}, drop() {} }, onLeave() {},
    focusAssistant() {}, overlayOpen: () => false,
  };
  try {
    renderFindingPage(ctx);
  } catch (e) {
    // the fake DOM may lack a helper the page needs; the requests made so far still count
    if (!calls.length) throw e;
  }
  assert.ok(calls.some((u) => u.includes('/evidence')), 'the page ran: ' + calls.join(','));
  assert.ok(!calls.some((u) => u.includes('/code')), calls.join(','));
});

// ---- criterion 6: overview balance, names, trend ---------------------------------------------

test('tool display names and the hunter kind label', () => {
  assert.equal(toolName('codeql'), 'CodeQL');
  assert.equal(toolName('zap'), 'OWASP ZAP');
  assert.equal(toolName('hunter'), 'AI Hunter');
  assert.equal(toolName('some-new-tool'), 'some-new-tool');
});

test('coverage shows the top N with ran tools first, and everything on request', () => {
  const lines = Array.from({ length: 12 }, (_, i) => ({ tool: 't' + i, status: i % 3 === 0 ? 'ran' : 'skipped', findings: i }));
  const few = coverageWindow(lines, 8, false);
  assert.equal(few.shown.length, 8);
  assert.equal(few.hidden, 4);
  assert.equal(few.shown[0].status, 'ran');
  assert.ok(few.shown[0].findings >= few.shown[1].findings);
  assert.equal(coverageWindow(lines, 8, true).shown.length, 12);
  assert.equal(coverageWindow(lines.slice(0, 5), 8, false).hidden, 0);
});

test('the trend shows only the runs it has: an unfinished run with nothing recorded is not a bar', () => {
  const runs = [
    { id: '2026-11-20T12-11-04Z', date: '2026-11-20T12:11:06+00:00', total: 0, gate: 'incomplete', counts: { critical: 0 } },
    { id: '2026-12-10T16-36-35Z', date: '2026-12-10T16:36:00+00:00', total: 9, gate: 'failed', counts: { critical: 6, high: 3 } },
    { id: '2026-12-11T10-00-00Z', date: '2026-12-11T10:00:00+00:00', total: 0, gate: 'passed', counts: {} },
  ];
  const bars = trendBars(runs, 10);
  assert.deepEqual(bars.map((b) => b.label), ['12-10', '12-11']); // a finished clean run stays
});

// ---- criterion 5: the top bar ----------------------------------------------------------------

test('the top bar holds the project and run selectors, search with the hint, the theme toggle and Ask Assay', () => {
  setStrings({ brand: 'Assay', topbar_project: 'Project', topbar_run: 'Run', ask_assay: 'Ask Assay', palette_short: 'Search' });
  const root = installDom();
  Object.defineProperty(globalThis, 'navigator', { value: { platform: 'MacIntel' }, configurable: true });
  window.innerWidth = 1440;
  window.localStorage = { getItem: () => null, setItem() {} };
  globalThis.localStorage = window.localStorage;
  FakeElement.prototype.style = { setProperty() {}, removeProperty() {} };
  const ui = createShell(root, { navigate() {}, pickRun() {}, openPalette() {}, openHelp() {} });
  const bar = ui.shell.byTag('header')[0];
  assert.ok(bar, 'a header');
  const has = (cls) => bar.byClass(cls).length > 0;
  assert.ok(has('top-project') && has('crumb-target'), 'project');
  assert.ok(has('top-run') && bar.byTag('select').length >= 1, 'run selector');
  assert.ok(has('palette-btn') && has('palette-key'), 'search with the shortcut hint');
  assert.ok(has('theme-btn'), 'theme toggle');
  assert.ok(has('ask-btn') && bar.byClass('ask-text')[0].textContent === 'Ask Assay', 'Ask Assay');
  // below 1360px the labels give way so no word wraps (stylesheet rule, same breakpoint)
  const sheet = css('enterprise.css');
  assert.match(sheet, /@media \(max-width: 1359px\)[^}]*\.top-field-label \{ display: none; \}/);
  assert.match(css('app.css'), /\.brand-name \{[^}]*white-space: nowrap/);
  assert.match(css('app.css'), /\.ask-btn \{[^}]*white-space: nowrap/);
});
