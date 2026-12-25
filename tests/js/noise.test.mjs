// false-positive-reduction S3 (criteria 26, 28, 29): the pure rules of the likely-noise group and
// the report script that draws it, proved in Node.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

import { installDom } from './fake-dom.mjs';
import {
  isCollapsed, noiseCodes, reasonLine, rowsFromReport,
} from '../../src/assay/web/static/table-model.js';
import { createTable } from '../../src/assay/web/static/table-view.js';
import { setStrings } from '../../src/assay/web/static/i18n.js';

const sig = (code, effect = 'noise', text = code + ' because') => ({ code, effect, weight: 30, reason: text, text });
const block = (hint, signals = [], extra = {}) => ({ v: 1, hint, score: 20, signals, floor: null, duplicate_of: null, ...extra });
const occ = (id, severity, noise, extra = {}) => ({
  id, severity, state: 'needs_validation', title: 't' + id, where: 'a.py:1', tools: ['semgrep'], noise, ...extra,
});
const group = (occurrences, kind = 'sast') => ({
  key: 'k' + occurrences[0].id, kind, severity: 'high', title: 'g', rule_id: 'r', count: occurrences.length,
  tools: ['semgrep'], cwe: [], advisory: null, package: null, fix: { text: 'fix', url: null },
  occurrences, extra: [],
});

test('a likely_noise finding is collapsed; a floor, a critical or a plain one never is', () => {
  const rows = rowsFromReport({ groups: [group([
    occ('1', 'low', block('likely_noise', [sig('test_file')])),
    occ('2', 'low', block('likely_noise', [sig('test_file')], { floor: 'confirmed' })),
    occ('3', 'critical', block('likely_noise', [sig('test_file')])),
    occ('4', 'low', block('needs_review')),
    occ('5', 'low', null),
  ])] });
  assert.deepEqual(rows.map(isCollapsed), [true, false, false, false, false]);
  assert.equal(rows[4].noise, null); // an older run: no block, nothing collapsed
});

test('signal counts and the reason line of the collapsed rows', () => {
  const rows = rowsFromReport({ groups: [group([
    occ('1', 'low', block('likely_noise', [sig('test_file', 'noise', 'in a test path'), sig('dev_only')])),
    occ('2', 'low', block('likely_noise', [sig('test_file')])),
    occ('3', 'low', block('likely_noise', [sig('history_repeat'), sig('corroborated', 'real')])),
  ])] });
  assert.deepEqual(noiseCodes(rows), [['test_file', 2], ['dev_only', 1], ['history_repeat', 1]]);
  assert.equal(reasonLine(rows[0]), 'in a test path; dev_only because');
});

test('the table marks a likely-noise row with its reasons and a marked-real row differently', () => {
  const host = installDom();
  setStrings({ noise_badge: 'likely noise', noise_badge_real: 'marked real', tbl_label: 'Findings' });
  const rows = rowsFromReport({ groups: [group([
    occ('1', 'low', block('likely_noise', [sig('test_file', 'noise', 'in a test path')])),
    occ('2', 'low', block('needs_review', [], { label: { label: 'real' }, recorded_hint: 'likely_noise' })),
    occ('3', 'low', block('needs_review')),
  ])] });
  const table = createTable({ go() {}, ask() {} }, { onSort() {}, kindName: (k) => k });
  host.appendChild(table.el);
  table.setRows(rows, 'severity', 'asc');
  const badges = host.byClass('noise-badge');
  assert.deepEqual(badges.map((b) => b.textContent), ['likely noise', 'marked real']);
  assert.equal(badges[0].title, 'in a test path');
});

function loadReport() {
  const src = readFileSync(new URL('../../src/assay/report/assets/report.js', import.meta.url), 'utf8');
  return new Function(src + '\nreturn renderReport;')();
}

const UI = new Proxy({
  title: 'r', target: 't', commit: 'c', date: 'd', exit: 'e', by_severity: 'S', by_kind: 'K', coverage: 'C',
  tool: 'Tool', kind: 'Kind', status: 'St', reason: 'Re', all: 'All', severity: 'Sev', search: 'Search',
  findings: 'findings', fix: 'Fix', occurrences: 'occ', more: 'more {n}', none: 'none', shown: '{shown} of {total}, {findings}',
  noise_group: 'Likely noise ({n})', noise_empty: 'Nothing was grouped as noise', noise_hint: 'hint',
  noise_why: 'Why this was grouped as noise', noise_marked_real: 'Marked real by you',
  noise_shown: '{m} shown, {n} collapsed as likely noise', sig_test_file: 'test file',
}, { get: (t, k) => (k in t ? t[k] : String(k)) });

function reportData(groups) {
  return {
    lang: 'en', ui: UI, limit: 50,
    header: { target: 'x', commit: null, ref: null, date: 'd', exit_code: 0, exit_reason: 'gate passed (--fail-on never)' },
    counts: { severity: {}, kind: { sast: 3 }, total: 3 },
    coverage: [], groups,
  };
}

test('report: likely noise is a collapsed group with the reasons, and no finding leaves the page', () => {
  const root = installDom();
  const D = reportData([group([
    occ('1', 'high', block('needs_review')),
    occ('2', 'low', block('likely_noise', [sig('test_file', 'noise', 'in a test path')])),
    occ('3', 'low', block('likely_noise', [sig('test_file', 'noise', 'in a test path')])),
  ])]);
  loadReport()(root, D, { embedded: true });
  const [details] = root.byClass('noise-group');
  assert.ok(details, 'the group exists');
  assert.equal(details.byTag('summary')[0].textContent, 'Likely noise (2)');
  assert.equal(details.attrs.get('open'), undefined); // closed on load
  const why = details.byClass('noise-why');
  assert.equal(why.length, 2);
  assert.ok(why.every((w) => w.textContent.includes('in a test path')));
  assert.deepEqual(details.byClass('chip').map((c) => c.textContent), ['test file: 2']);
  const all = root.byClass('occ').flatMap((u) => u.children);
  assert.equal(all.length, 3); // every finding is still on the page
  assert.ok(root.findAll((e) => e.classes().includes('muted') && /1 shown, 2 collapsed/.test(e.textContent)).length >= 1);
});

test('report: a floor or critical finding stays in the main list; no noise block, no group', () => {
  const root = installDom();
  loadReport()(root, reportData([group([
    occ('1', 'critical', block('likely_noise', [sig('test_file')])),
    occ('2', 'low', block('likely_noise', [sig('test_file')], { floor: 'confirmed' })),
  ])]), { embedded: true });
  const [details] = root.byClass('noise-group');
  assert.equal(details.byTag('summary')[0].textContent, 'Likely noise (0)');
  assert.ok(details.byClass('muted').some((m) => m.textContent === 'Nothing was grouped as noise'));
  const plain = installDom();
  loadReport()(plain, reportData([group([occ('1', 'low', undefined)])]), { embedded: true });
  assert.equal(plain.byClass('noise-group').length, 0);
});

test('report: the hunt egress block renders with its counts and hosts (hunt-hardening criterion 32)', () => {
  const root = installDom();
  const D = reportData([group([occ('1', 'low', undefined)])]);
  D.ui = new Proxy({ ...UI, hegr_title: 'Egress', hegr_passed: 'passed {blocked}/{probes}', hegr_failed: 'failed',
    hegr_attempts: '{n} attempts', hegr_not_counted: 'not counted' }, { get: (t, k) => (k in t ? t[k] : String(k)) });
  D.hunt_egress = { self_test: 'passed', probes: 5, blocked: 4, attempts_blocked: 1, hosts: ['example.com'] };
  loadReport()(root, D, { embedded: true });
  const text = root.byTag('p').map((e) => e.textContent);
  assert.ok(text.includes('passed 4/5') && text.includes('1 attempts'));
  assert.deepEqual(root.byClass('hunt-egress')[0].children.map((c) => c.textContent), ['example.com']);
  D.hunt_egress = { self_test: 'failed', probes: 5, blocked: 3, attempts_blocked: null, hosts: [] };
  const again = installDom();
  loadReport()(again, D, { embedded: true });
  const t2 = again.byTag('p').map((e) => e.textContent);
  assert.ok(t2.includes('failed') && t2.includes('not counted'));
  assert.equal(again.byClass('hunt-egress').length, 0);
});

test('report: the hunter tasks table renders rows, the clean disclaimer and the cut (hunt-tasks criterion 57)', () => {
  const root = installDom();
  const D = reportData([group([occ('1', 'low', undefined)])]);
  D.ui = new Proxy({ ...UI, htask_title: 'Tasks', htask_summary: '{planned}/{clean}', htask_clean: 'saw nothing in {n}',
    htask_cut: '{n} more', htask_state_clean: 'clean!', htask_reason_cut_short: 'cut short' }, { get: (t, k) => (k in t ? t[k] : String(k)) });
  D.hunt_tasks = { planned: 2, tested: 1, clean: 1, not_tested: 0, cut: 3, rows: [
    { id: 'T-1', class: 'sqli', target: 'GET /s', state: 'clean', reason: null, cost: 0.1, requests: 3, evidence: ['task:T-1#1'] },
    { id: 'T-2', class: null, target: '', state: 'tested', reason: 'cut_short', cost: null, requests: 1, evidence: [] },
  ] };
  loadReport()(root, D, { embedded: true });
  const cells = root.byTag('td').map((e) => e.textContent);
  assert.ok(cells.includes('saw nothing in 3 (task:T-1#1)') && cells.includes('$0.1000') && cells.includes('cut short') && cells.includes('clean!'));
  assert.ok(!cells.includes('cut_short') && !cells.includes('clean'));
  const text = root.byTag('p').map((e) => e.textContent);
  assert.ok(text.includes('2/1') && text.includes('3 more'));
});
