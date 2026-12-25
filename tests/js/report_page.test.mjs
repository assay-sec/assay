// The report page as a reader uses it: the verdict, the severity tiles as a filter, and the switch
// between what a change introduces and everything. Data written by tests/test_ci_report_formats.py.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

import { installDom } from './fake-dom.mjs';

const CASES = JSON.parse(readFileSync(process.env.ASSAY_REPORT_CASES, 'utf8'));
const SOURCE = readFileSync(new URL('../../src/assay/report/assets/report.js', import.meta.url), 'utf8');
const renderReport = new Function(`${SOURCE}\nreturn renderReport;`)();

function render(name) {
  const root = installDom();
  renderReport(root, CASES[name], {});
  return root;
}
const tiles = (root) => root.byClass('r-tile').map((t) => t.byClass('r-n')[0].textContent).join(' ');
const titles = (root) => root.byClass('r-title').map((t) => t.textContent);

test('page: the verdict is the first thing, in words', () => {
  const root = render('all');
  assert.equal(root.byClass('r-word')[0].textContent, 'Failed');
  assert.ok(root.byClass('r-v-fail').length === 1);
  assert.ok(!root.textContent.includes('undefined') && !root.textContent.includes('[object'));
});

test('page: a severity tile filters the list and keeps every count', () => {
  const root = render('all');
  assert.equal(tiles(root), '0 2 0 1 0');
  assert.equal(titles(root).length, 3);
  root.byClass('r-tile')[3].click();
  assert.deepEqual(titles(root), ['title 3']);
  assert.equal(tiles(root), '0 2 0 1 0');
  root.byClass('r-tile')[3].click(); // the same tile again removes the filter
  assert.equal(titles(root).length, 3);
});

test('page: a run with a base opens on what the change introduces, and can show the rest', () => {
  const root = render('new');
  assert.deepEqual(titles(root), ['title 2']);
  assert.ok(root.textContent.includes('This change introduces 1; 2 were already there.'));
  const box = root.byTag('input').find((i) => i.id === 'report-new');
  assert.equal(box.checked, true);
  box.checked = false;
  box.dispatch('change');
  assert.equal(titles(root).length, 3);
});

test('page: a change that introduces nothing shows everything and says so', () => {
  const root = render('none');
  assert.equal(titles(root).length, 3);
  assert.ok(root.textContent.includes('This change introduces no problem; 3 were already there.'));
  assert.ok(!root.byTag('input').some((i) => i.id === 'report-new'));
});

test('page: a tile shows the findings it counted, also in a group of several severities', () => {
  const root = render('mixed');
  assert.equal(tiles(root), '1 0 1 1 0');
  root.byClass('r-tile')[2].click();
  assert.deepEqual(titles(root), ['middle']);
  assert.equal(root.byClass('occ')[0].children.length, 1);
});

test('page: what a change introduces is not shown as the older, worse finding of its group', () => {
  const root = render('mixed-new');
  assert.deepEqual(titles(root), ['leak']);
  assert.ok(root.byClass('group')[0].className.includes('r-low'));
});
