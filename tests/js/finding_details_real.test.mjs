import test from 'node:test';
import assert from 'node:assert/strict';
import { CWE_CATEGORY, cweCategory, teachingSections, whyItems } from '../../src/assay/web/static/finding-details-model.js';
import { toolName, toolsLine } from '../../src/assay/web/static/overview-model.js';
import { codeFailure, codeLookup } from '../../src/assay/web/static/code-lookup-model.js';

const mk = (over) => ({ id: 'x', kind: 'sast', severity: 'high', title: 't', sources: [{ tool: 'semgrep' }], references: { cwe: [] }, location: {}, ...over });
const keys = (f, id, group = null) => teachingSections({ finding: f, group, fixes: null })
  .find((s) => s.id === id).items.filter((i) => i.type === 'key').map((i) => i.key);

test('a SAST finding of CWE-327 gets the crypto text, never the injection one', () => {
  const f = mk({ references: { cwe: ['CWE-327'] } });
  assert.equal(cweCategory(f, null), 'crypto');
  assert.ok(keys(f, 'attack').includes('td_attack_cat_crypto'));
  assert.ok(!keys(f, 'attack').includes('td_attack_sast'));
});

test('categories: injection, access, deserialization, SSRF, exposure; no CWE gets the neutral text', () => {
  const cat = (cwe) => cweCategory(mk({ references: { cwe: [cwe] } }), null);
  assert.equal(cat('CWE-917'), 'injection');
  assert.equal(cat('CWE-862'), 'access');
  assert.equal(cat('CWE-502'), 'deserialization');
  assert.equal(cat('CWE-918'), 'ssrf');
  assert.equal(cat('CWE-209'), 'exposure');
  assert.equal(cat('CWE-611'), 'xxe');
  assert.equal(cat('CWE-1021'), null);
  assert.ok(keys(mk({ references: { cwe: ['CWE-1021'] } }), 'attack').includes('td_attack_sast'));
  assert.ok(keys(mk(), 'attack').includes('td_attack_sast'));
  // a CWE with its own text keeps it
  assert.ok(keys(mk({ references: { cwe: ['CWE-89'] } }), 'attack').includes('td_attack_cwe_89'));
});

test('a DS-0017 IaC finding gets the neutral IaC text', () => {
  const f = mk({ kind: 'iac', title: 'RUN update alone', sources: [{ tool: 'trivy' }], rule_id: 'DS-0017' });
  assert.deepEqual(keys(f, 'attack'), ['td_attack_iac']);
});

test('version and direct-dependency reasons only for sca and image', () => {
  const pri = { why: [{ factor: 'severity', text: 'severity medium' }, { factor: 'nofix', text: 'no fixed version known' },
    { factor: 'direct', text: 'direct dependency' }, { factor: 'fix', text: 'fix exists (1.2.3)' }] };
  const names = (f) => whyItems(pri, f).map((w) => w.key);
  assert.deepEqual(names({ kind: 'supply-chain', severity: 'medium' }), ['td_why_severity']);
  for (const kind of ['sast', 'secret', 'iac']) assert.deepEqual(names({ kind, severity: 'medium' }), ['td_why_severity']);
  assert.deepEqual(names({ kind: 'sca', severity: 'medium' }), ['td_why_severity', 'td_why_nofix', 'td_why_direct', 'td_why_fix_unknown']);
  assert.ok(names({ kind: 'image', severity: 'medium' }).includes('td_why_nofix'));
  const sections = teachingSections({ finding: { id: 's', kind: 'supply-chain', severity: 'medium', title: 'a', sources: [{ tool: 'supply-chain' }], references: { cwe: [] }, location: {} }, priority: pri });
  const whys = sections.find((s) => s.id === 'impact').items.find((i) => i.type === 'whys');
  assert.deepEqual(whys.items.map((w) => w.key), ['td_why_severity']);
});

test('every CWE of the map gets the text of its own category, and no other', () => {
  const seen = new Set();
  for (const [category, list] of Object.entries(CWE_CATEGORY)) {
    for (const n of list) {
      assert.ok(!seen.has(n), 'CWE-' + n + ' is in two categories');
      seen.add(n);
      for (const form of [n, 'CWE-' + n]) {
        const f = mk({ references: { cwe: [form] } });
        assert.equal(cweCategory(f, null), category, 'CWE-' + n);
        const attack = keys(f, 'attack');
        // a CWE with a text of its own (89, 78, ...) keeps it; every other one gets its category text
        assert.ok(attack.includes('td_attack_cat_' + category) || attack.includes('td_attack_cwe_' + n), 'CWE-' + n + ' ' + attack);
        for (const other of Object.keys(CWE_CATEGORY)) {
          if (other !== category) assert.ok(!attack.includes('td_attack_cat_' + other), 'CWE-' + n + ' got ' + other);
        }
      }
    }
  }
  assert.ok(seen.has('759') && seen.has('760') && CWE_CATEGORY.crypto.includes('759') && CWE_CATEGORY.crypto.includes('760'));
  assert.ok(!CWE_CATEGORY.injection.includes('611'));
});

test('an IaC finding keeps the neutral text and shows the rule text as the tool\'s words', () => {
  const f = mk({ kind: 'iac', title: 'Rule title', description: 'The rule says the image must pin updates.', rule_id: 'DS-0017' });
  const items = teachingSections({ finding: f, fixes: null }).find((s) => s.id === 'attack').items;
  assert.equal(items[0].key, 'td_attack_iac');
  assert.equal(items[1].text, 'The rule says the image must pin updates.');
  assert.equal(items[1].fromTool, true);
  const same = teachingSections({ finding: mk({ kind: 'iac', title: 'Same', description: 'Same' }), fixes: null })
    .find((s) => s.id === 'attack').items;
  assert.equal(same.length, 1); // a description equal to the title says nothing more
});

test('the drawer shows display names for the tool ids of a finding', () => {
  assert.equal(toolName('supply-chain'), 'Supply chain');
  assert.equal(toolsLine({ tools: ['supply-chain'] }), 'Supply chain');
  assert.equal(toolsLine({ tools: ['semgrep', 'trivy', 'unknown-tool'] }), 'Semgrep, Trivy, unknown-tool');
  assert.equal(toolsLine({ tools: [] }), '\u2014');
  assert.equal(toolsLine({}), '\u2014');
});

test('the code lookup says every soft reason in a key, never the server text', () => {
  const key = (reason) => codeLookup({ available: false, reason });
  assert.deepEqual(key('not_found'), { show: 'message', key: 'code_unavailable' });
  assert.deepEqual(key('too_large'), { show: 'message', key: 'code_too_large' });
  assert.deepEqual(key('line_past_end'), { show: 'message', key: 'code_line_past_end' });
  assert.deepEqual(key('unreadable'), { show: 'message', key: 'code_unreadable' });
  assert.deepEqual(key('scan_unavailable'), { show: 'message', key: 'code_scan_unavailable' });
  assert.deepEqual(key('something_new'), { show: 'message', key: 'code_unavailable' });
  assert.deepEqual(codeLookup({ path: 'a.py', lines: ['x'] }), { show: 'excerpt' });
  assert.deepEqual(codeLookup(null), { show: 'excerpt' });
});

test('a failed code request is a translated sentence, a refusal is not shown raw', () => {
  const none = { status: 422, message: 'this finding has no file and line to show' };
  assert.deepEqual(codeFailure(none, 'code_none'), { key: 'code_none' });
  assert.deepEqual(codeFailure({ status: 422, message: "'..' is not allowed" }, 'code_none'), { key: 'code_refused' });
  assert.deepEqual(codeFailure({ status: 500, message: 'boom' }, 'code_none'), { key: 'code_failed', reason: 'boom' });
});

// How to fix and how to prevent are specific to the weakness category, in both languages.
const CATEGORY_CWE = { injection: '94', xxe: '611', crypto: '327', access: '862', deserialization: '502', ssrf: '918', exposure: '209' };

test('every category gets its own fix and prevent text, in en and pt-BR, not the fallback', async () => {
  const py = await import('node:child_process');
  const dump = py.execFileSync('python3', ['-c',
    'import json;from assay.web.i18n_details import DETAILS_EN as E,DETAILS_PT as P;print(json.dumps([E,P]))'],
  { cwd: new URL('../../', import.meta.url), env: { ...process.env, PYTHONPATH: 'src' } }).toString();
  const [en, pt] = JSON.parse(dump);
  assert.deepEqual(Object.keys(CATEGORY_CWE).sort(), Object.keys(CWE_CATEGORY).sort());
  const seen = new Set();
  for (const [cat, cwe] of Object.entries(CATEGORY_CWE)) {
    const f = mk({ references: { cwe: ['CWE-' + cwe] } });
    const fix = keys(f, 'fix'); const prevent = keys(f, 'prevent');
    assert.deepEqual(fix, ['td_fix_cat_' + cat], cat);
    assert.ok(prevent.includes('td_prevent_cat_' + cat), cat);
    for (const k of ['td_fix_cat_' + cat, 'td_prevent_cat_' + cat]) {
      for (const table of [en, pt]) assert.ok(table[k] && table[k].length > 60, k);
      assert.notEqual(pt[k], en[k]);
      assert.ok(!seen.has(en[k]), 'distinct text ' + k);
      seen.add(en[k]);
    }
    assert.ok(!fix.includes('td_fix_sast') && !prevent.every((p) => p === 'td_prevent_sast'));
  }
  for (const cwe of ['89', '78', '79', '22', '798']) {
    const f = mk({ references: { cwe: ['CWE-' + cwe] } });
    assert.deepEqual(keys(f, 'fix'), ['td_fix_cwe_' + cwe]);
    assert.ok(en['td_fix_cwe_' + cwe] && pt['td_fix_cwe_' + cwe]);
  }
});

test('each category fix gives the right guidance, in en and the key terms in pt-BR', async () => {
  const py = await import('node:child_process');
  const dump = py.execFileSync('python3', ['-c',
    'import json;from assay.web.i18n_details import DETAILS_EN as E,DETAILS_PT as P;print(json.dumps([E,P]))'],
  { cwd: new URL('../../', import.meta.url), env: { ...process.env, PYTHONPATH: 'src' } }).toString();
  const [en, pt] = JSON.parse(dump);
  const fix = (t, c) => t['td_fix_cat_' + c];
  const has = (t, re, msg) => assert.match(t, re, msg);
  // crypto: Argon2id for passwords, MD5/SHA-1 only named as what NOT to use, fresh IV or nonce
  has(fix(en, 'crypto'), /Argon2id/); has(fix(en, 'crypto'), /\(not MD5 or SHA-1\)/);
  has(fix(en, 'crypto'), /AES-GCM/); has(fix(en, 'crypto'), /IV or nonce/);
  has(fix(en, 'crypto'), /never reused/); has(fix(en, 'crypto'), /secure random/);
  assert.ok(!/use (MD5|SHA-?1)\b/i.test(fix(en, 'crypto')));
  for (const k of [/Argon2id/, /não MD5 nem SHA-1/, /IV ou nonce/, /nunca se repete/, /AES-GCM/]) has(fix(pt, 'crypto'), k);
  // injection
  has(fix(en, 'injection'), /bound parameter/); has(fix(en, 'injection'), /fixed list/);
  has(fix(pt, 'injection'), /parâmetro ligado/); has(fix(pt, 'injection'), /lista fixa/);
  // xxe
  has(fix(en, 'xxe'), /Turn off DTDs/); has(fix(en, 'xxe'), /external entities/); has(fix(en, 'xxe'), /defusedxml/);
  has(fix(pt, 'xxe'), /Desligue DTDs/); has(fix(pt, 'xxe'), /entidades externas/); has(fix(pt, 'xxe'), /defusedxml/);
  // ssrf
  has(fix(en, 'ssrf'), /Allow only known destinations/); has(fix(en, 'ssrf'), /connect to that checked address/);
  has(fix(en, 'ssrf'), /DNS rebinding/); has(fix(en, 'ssrf'), /redirects/);
  has(fix(pt, 'ssrf'), /destinos conhecidos/); has(fix(pt, 'ssrf'), /conecte a esse endereço conferido/); has(fix(pt, 'ssrf'), /DNS rebinding/);
  // deserialization
  has(fix(en, 'deserialization'), /Do not rebuild objects from untrusted bytes/); has(fix(en, 'deserialization'), /JSON/);
  has(fix(en, 'deserialization'), /signature/);
  has(fix(pt, 'deserialization'), /bytes não confiáveis/); has(fix(pt, 'deserialization'), /assinatura/);
  // access
  has(fix(en, 'access'), /on the server/); has(fix(en, 'access'), /deny by default/); has(fix(en, 'access'), /own this record/);
  has(fix(pt, 'access'), /no servidor/); has(fix(pt, 'access'), /negue por padrão/);
  // exposure
  has(fix(en, 'exposure'), /generic message/); has(fix(en, 'exposure'), /server log/);
  has(fix(pt, 'exposure'), /genérica/); has(fix(pt, 'exposure'), /log do servidor/);
});

test('an unmapped CWE keeps the neutral fallback and the CWE-327 finding shows the crypto fix', () => {
  const none = teachingSections({ finding: mk({ references: { cwe: ['CWE-1021'] } }), group: { fix: null, cwe: [] }, fixes: null });
  assert.ok(!none.some((s) => s.id === 'fix'), 'no invented fix text for an unmapped CWE');
  assert.ok(keys(mk({ references: { cwe: ['CWE-1021'] } }), 'prevent').includes('td_prevent_sast'));
  const group = { fix: { text: 'veja a descrição da fraqueza' }, cwe: [] };
  const items = teachingSections({ finding: mk({ references: { cwe: ['CWE-327'] } }), group, fixes: null }).find((s) => s.id === 'fix').items;
  assert.equal(items[0].key, 'td_fix_cat_crypto');
  assert.equal(items[0].general, true);
  assert.equal(items[1].text, 'veja a descrição da fraqueza');
});

test('a weakness with its own prevent text shows only that text, not the kind text as well', () => {
  const prevent = keys(mk({ references: { cwe: ['CWE-327'] } }), 'prevent');
  assert.deepEqual(prevent, ['td_prevent_cat_crypto']);
});
