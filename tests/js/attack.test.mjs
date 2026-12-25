// exploit-narrative S3 (criteria 27, 28): the report script and the finding page card, run in Node
// with the fake DOM. A hostile narrative must land as text, never as an element.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

import { installDom } from './fake-dom.mjs';
import { setStrings } from '../../src/assay/web/static/i18n.js';

const REPORT = new URL('../../src/assay/report/assets/report.js', import.meta.url);
const WORDS = {
  attack_title: 'Attack scenario (advisory)', attack_label: 'Unverified: narrated, not reproduced',
  attack_model: 'Written by {model} ({driver})', attack_pre: 'Preconditions',
  attack_input: 'What the attacker controls', attack_payload: 'Example input',
  attack_effect: 'Observable effect', attack_fix: 'Fix', attack_based: 'Based on {path}, lines {start} to {end}',
  attack_none: 'No scenario: {reason}', attack_note: 'A model narrative.',
  attack_reason_no_code: 'the flagged code could not be read',
};
const HOSTILE = '<img src=x onerror=alert(1)><script>alert(2)</script>';

function block(over = {}) {
  return Object.assign({
    v: 1, status: 'unverified', model: 'qwen3:8b', driver: 'openai', at: '2026-11-21T10:00:00Z',
    scenario: {
      preconditions: [HOSTILE, 'second'], attacker_input: HOSTILE, example_payload: HOSTILE,
      effect: HOSTILE, fix: HOSTILE,
    },
    based_on: { path: 'app.py', start: 5, end: 35 },
  }, over);
}

function renderReport(attack) {
  const root = installDom();
  const data = {
    lang: 'en', ui: new Proxy({}, { get: (_t, k) => WORDS[k] || String(k) }), limit: 50,
    header: { target: 't', commit: null, date: 'd', exit_code: 0, exit_reason: 'x' },
    counts: { severity: {}, kind: { sast: 1 }, total: 1 }, coverage: [],
    groups: [{
      key: 'k', kind: 'sast', severity: 'low', title: 'g', rule_id: 'r', count: 1, tools: ['semgrep'],
      fix: { text: 'f' }, extra: [],
      occurrences: [{ id: 'a'.repeat(16), severity: 'low', state: 'confirmed', title: 'o', where: 'w', tools: ['semgrep'], attack }],
    }],
  };
  const fn = new Function('document', 'window', fs.readFileSync(REPORT, 'utf8') + '\nreturn renderReport;');
  fn(globalThis.document, globalThis.window)(root, data);
  return root;
}

test('report attack: the label, the fields and the hostile text as text only', () => {
  const root = renderReport(block());
  const t = root.textContent;
  assert.match(t, /Unverified: narrated, not reproduced/);
  assert.match(t, /Written by qwen3:8b \(openai\)/);
  assert.match(t, /Based on app\.py, lines 5 to 35/);
  assert.ok(t.includes(HOSTILE));
  assert.equal(root.byTag('img').length, 0);
  assert.equal(root.byTag('script').length, 0);
});

test('report attack: not narrated shows the reason in words and no scenario', () => {
  const root = renderReport({ v: 1, status: 'not_narrated', reason: 'no_code' });
  assert.match(root.textContent, /No scenario: the flagged code could not be read/);
  assert.doesNotMatch(root.textContent, /Preconditions/);
});

test('finding page attack card: label, fields and hostile text as text only', async () => {
  installDom();
  setStrings(WORDS);
  const { attackCard } = await import('../../src/assay/web/static/finding-page.js');
  const card = attackCard({ attack: block() });
  const t = card.textContent;
  assert.match(t, /Unverified: narrated, not reproduced/);
  assert.match(t, /Based on app\.py, lines 5 to 35/);
  assert.ok(t.includes(HOSTILE));
  assert.equal(card.byTag('img').length, 0);
  assert.equal(card.byTag('script').length, 0);
});

test('finding page attack card: nothing without a usable block', async () => {
  installDom();
  const { attackCard } = await import('../../src/assay/web/static/finding-page.js');
  assert.equal(attackCard({}), null);
  assert.equal(attackCard({ attack: { status: 'confirmed' } }), null);
});
