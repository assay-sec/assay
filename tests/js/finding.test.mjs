// web-redesign S4 (criteria 53, 54, 56, 59, 63): the pure rules of the finding page, proved in Node
// with the values of the plan.
import test from 'node:test';
import assert from 'node:assert/strict';

import { installDom } from './fake-dom.mjs';
import { setStrings } from '../../src/assay/web/static/i18n.js';
import { historyCard } from '../../src/assay/web/static/finding-page.js';
import {
  backTarget, evidenceText, proofText, excerptLines, factsOf, findGroup, isBackKey, longTimeline,
  referenceList, timelineRows,
} from '../../src/assay/web/static/finding-model.js';

test('finding evidence is text cut to 500 characters', () => {
  assert.equal(evidenceText(undefined), null);
  assert.equal(evidenceText(''), null);
  assert.equal(evidenceText('abc'), 'abc');
  assert.equal(evidenceText('x'.repeat(500)).length, 500);
  assert.equal(evidenceText('x'.repeat(501)).length, 500);
  });

test('finding facts: supply-chain shows package, version, scope and chain', () => {
  const facts = factsOf({
    kind: 'supply-chain',
    location: { package: 'uvicorn', version: '0.54.0', scope: 'production', chain: ['app', 'uvicorn'], file: 'a.py', line: 3 },
  });
  const map = Object.fromEntries(facts);
  assert.equal(map.fact_package, 'uvicorn');
  assert.equal(map.fact_version, '0.54.0');
  assert.equal(map.fact_scope, 'production');
  assert.equal(map.fact_chain, 'app › uvicorn');
  assert.equal(map.fact_file, 'a.py:3');
  assert.deepEqual(factsOf({ kind: 'sast', location: { path: 'src/a.py', line: 7 } }), [['fact_file', 'src/a.py:7']]);
  assert.deepEqual(factsOf({ kind: 'sast', location: {} }), []);
});

test('finding facts: supply-chain in-package file shows file_line, falling back to line', () => {
  const loc = { package: 'p', file: 'a.py', line: 1 };
  assert.equal(Object.fromEntries(factsOf({ kind: 'supply-chain', location: { ...loc, file_line: 3 } })).fact_file, 'a.py:3');
  assert.equal(Object.fromEntries(factsOf({ kind: 'supply-chain', location: { ...loc, line: null, file_line: 3 } })).fact_file, 'a.py:3');
  assert.equal(Object.fromEntries(factsOf({ kind: 'supply-chain', location: loc })).fact_file, 'a.py:1');
});

test('finding code excerpt: numbered lines and the finding line marked', () => {
  const ex = { path: 'a.py', start_line: 8, end_line: 12, line: 10, lines: ['a', 'b', 'c', 'd', 'e'] };
  const lines = excerptLines(ex);
  assert.deepEqual(lines.map((l) => l.n), [8, 9, 10, 11, 12]);
  assert.deepEqual(lines.filter((l) => l.hit).map((l) => l.n), [10]);
  assert.deepEqual(excerptLines(ex, 11).filter((l) => l.hit).map((l) => l.n), [10, 11]);
  assert.deepEqual(excerptLines(ex, 3).filter((l) => l.hit).map((l) => l.n), [10]); // end before start
});

test('finding references: CVE, CWE and advisory as text, none when empty', () => {
  assert.deepEqual(referenceList({ references: { cve: null, cwe: [] } }, null), []);
  const refs = referenceList(
    { references: { cve: 'CVE-2026-1', cwe: ['CWE-79'], advisory: 'https://evil.test/x' } },
    { cwe: ['CWE-79', 'CWE-20'], advisory: null },
  );
  assert.deepEqual(refs, [
    ['ref_cve', 'CVE-2026-1'], ['ref_cwe', 'CWE-79'], ['ref_cwe', 'CWE-20'], ['ref_advisory', 'https://evil.test/x'],
  ]);
});

test('finding history timeline marks the severity change in text', () => {
  const rows = timelineRows([
    { run: 'a', date: 'd1', present: true, severity: 'high', state: 'confirmed' },
    { run: 'b', date: 'd2', present: false, severity: null, state: null },
    { run: 'c', date: 'd3', present: true, severity: 'medium', state: 'confirmed' },
    { run: 'd', date: 'd4', present: true, severity: 'medium', state: 'confirmed' },
  ]);
  assert.deepEqual(rows.map((r) => r.change), [null, null, 'high → medium', null]);
  assert.equal(longTimeline(new Array(10).fill({})), false);
  assert.equal(longTimeline(new Array(11).fill({})), true);
});

test('finding page shows the dalfox proof words, and only when the server sent them', () => {
  assert.equal(proofText({ proof: 'reflected, not replayed' }), 'reflected, not replayed');
  assert.equal(proofText({ proof: 'replayed: payload unencoded in HTML' }), 'replayed: payload unencoded in HTML');
  assert.equal(proofText({}), null);
  assert.equal(proofText(null), null);
  assert.equal(proofText({ proof: 5 }), null);
});

test('finding group lookup and back target', () => {
  const data = { groups: [{ key: 'k', occurrences: [{ id: '1' }], extra: [{ id: '2' }] }] };
  assert.equal(findGroup(data, '2').occ.id, '2');
  assert.equal(findGroup(data, '9'), null);
  assert.deepEqual(backTarget(null), { view: 'findings', params: {} });
  assert.deepEqual(backTarget({ view: 'sast', params: { sev: 'high' } }), { view: 'sast', params: { sev: 'high' } });
});

test('finding keyboard: Esc and Backspace go back outside fields only', () => {
  assert.equal(isBackKey({ key: 'Escape' }, false, false), true);
  assert.equal(isBackKey({ key: 'Backspace' }, false, false), true);
  assert.equal(isBackKey({ key: 'Backspace' }, true, false), false); // typing in the note
  assert.equal(isBackKey({ key: 'Escape' }, false, true), false); // a dialog owns Esc
  assert.equal(isBackKey({ key: 'Backspace', metaKey: true }, false, false), false);
  assert.equal(isBackKey({ key: 'a' }, false, false), false);
});

const HISTORY = [
  { run: 'a', date: '2026-11-01T10:00:00Z', present: true, severity: 'medium', state: 'confirmed' },
  { run: 'b', date: '2026-11-02T10:00:00Z', present: true, severity: 'high', state: 'confirmed' },
  { run: 'c', date: '2026-11-03T10:00:00Z', present: true, severity: 'high', state: 'confirmed' },
];

function changeText(words) {
  installDom();
  setStrings(words);
  const ctx = { go() {} };
  const box = historyCard(ctx, { run: 'c', finding: { id: 'x' }, history: HISTORY });
  return box.byClass('fp-tl-change').map((n) => n.textContent);
}

test('finding history: the severity change is translated in en and pt-BR', () => {
  const base = { sec_history: 'h', history_current: 'now', open_run: 'open', fstate_confirmed: 'c' };
  assert.deepEqual(changeText({
    ...base, severity_medium: 'medium', severity_high: 'high',
  }), ['medium → high']);
  assert.deepEqual(changeText({
    ...base, severity_medium: 'médio', severity_high: 'alto',
  }), ['médio → alto']);
});

test('finding history rows keep the raw change and add the earlier severity', () => {
  const rows = timelineRows(HISTORY);
  assert.deepEqual(rows.map((r) => [r.change, r.changedFrom]), [
    [null, null], ['medium → high', 'medium'], [null, null],
  ]);
});
