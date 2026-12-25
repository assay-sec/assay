// osv-native S3: the Upgrades view, run in Node with the fake DOM. Values come from the plan.
import test from 'node:test';
import assert from 'node:assert/strict';

import { installDom } from './fake-dom.mjs';
import { setStrings } from '../../src/assay/web/static/i18n.js';
import { renderFixes, summaryCounts } from '../../src/assay/web/static/fixes-view.js';
import { parseHash } from '../../src/assay/web/static/router.js';
import { NAV_ITEMS } from '../../src/assay/web/static/shell-model.js';

setStrings(new Proxy({}, { get: (_t, k) => (typeof k === 'string' ? k : ''), has: () => false }));

function item(extra = {}) {
  return Object.assign({
    ecosystem: 'RubyGems', package: 'addressable', path: 'Gemfile.lock', installed_version: '2.9.2',
    fix_version: '2.10.0', major_bump: false, fixes: new Array(14).fill('CVE-x'), unfixed: [],
    finding_ids: [], max_severity: 'medium', direct: false, carried_by: 'capybara',
  }, extra);
}

function draw(items) {
  const root = installDom();
  renderFixes({ el: root, data: { run: 'r1', items, computed: 'scan' } });
  return root.textContent;
}

test('the view is routed and listed', () => {
  assert.equal(parseHash('#/fixes?run=r1').view, 'fixes');
  assert.ok(NAV_ITEMS.some((i) => i.id === 'fixes' && i.label === 'nav_fixes'));
});

test('counts of upgrades, advisories closed and advisories in all', () => {
  const items = [item(), item({ package: 'rack', fix_version: null, fixes: [], unfixed: ['CVE-1', 'CVE-2'] })];
  assert.deepEqual(summaryCounts(items), { upgrades: 1, closed: 14, total: 16 });
});

test('a row shows package, installed, fix, closes, major and via', () => {
  const text = draw([item({ major_bump: true })]);
  for (const part of ['addressable', 'Gemfile.lock', '2.9.2', '2.10.0', '14', 'fixes_major', 'capybara']) {
    assert.ok(text.includes(part), part);
  }
});

test('no fix says so and counts the advisories with none', () => {
  const text = draw([item({ fix_version: null, fixes: [], unfixed: ['CVE-1'] })]);
  assert.match(text, /fixes_no_fix/);
  assert.match(text, /fixes_unfixed/);
});

test('no items is the empty state', () => {
  assert.match(draw([]), /fixes_empty/);
});

test('text from the run lands as text, never as markup', () => {
  const text = draw([item({ package: '<img src=x onerror=alert(1)>' })]);
  assert.ok(text.includes('<img src=x onerror=alert(1)>'));
});
