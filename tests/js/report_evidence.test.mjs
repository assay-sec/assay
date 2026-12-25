// finding-evidence fix pass (criteria 27, 28): the real report.js run on the real evidence object
// of the juice-shop SQL injection (5fbda7ce27e02e07), written by tests/test_evidence_report.py.
// It reads the text the browser would show; a block that printed nothing fails every assertion.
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

test('report evidence shows the proof of the SQL injection', () => {
  const root = render('full');
  const text = root.textContent;
  for (const needle of ['/rest/products/search', "q=a'", 'q=a%27', 'SQLITE_ERROR', 'curl -s', 'echo poc; exit 1',
    'target stopped: PoC failed, exit 2', 'benign value b17d9ccb3c069, exit 1', 'signature absent', 'sql_error_signature -> corroborated',
    'reproduced (full)', '3/3']) {
    assert.ok(text.includes(needle), needle);
  }
  assert.ok(!text.includes('[object Object]'));
  assert.ok(!text.includes('exit None') && !text.includes('undefined'));
  const marks = root.byTag('mark');
  assert.ok(marks.length >= 1 && marks.every((m) => m.textContent.length > 0));
  assert.ok(marks.some((m) => m.textContent.includes('SQLITE_ERROR')));
  assert.equal(root.byTag('script').length, 0);
});

test('report evidence in pt-BR words the control and the twin', () => {
  const text = render('pt').textContent;
  assert.ok(text.includes('alvo parado: a PoC falhou, saída 2'));
  assert.ok(text.includes('valor benigno b17d9ccb3c069, saída 1'));
  assert.ok(text.includes('reproduzido (full)'));
});

test('report over the cap keeps the proof, drops the timelines and says so in the header', () => {
  const text = render('capped').textContent;
  assert.ok(text.includes('/rest/products/search') && text.includes('SQLITE_ERROR') && text.includes('target stopped'));
  assert.ok(!text.includes('echo poc; exit 1'));
  assert.ok(text.includes('timelines (how each finding was found) are left out'));
});
