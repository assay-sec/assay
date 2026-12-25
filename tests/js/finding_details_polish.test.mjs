// finding-details-polish: the five problems of the final check on real data. Each test fails when
// the rule is wrong, not only when a literal leaves a file.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

import { FakeElement, installDom } from './fake-dom.mjs';
import { setStrings } from '../../src/assay/web/static/i18n.js';
import { SC_RULES, guarddogSlug, scSlug, teachingSections } from '../../src/assay/web/static/finding-details-model.js';
import { sectionCard } from '../../src/assay/web/static/finding-details.js';
import { distinctLinks, evidenceNotes, referenceList } from '../../src/assay/web/static/finding-model.js';
import { stateLabel } from '../../src/assay/web/static/state-label.js';
import { openPreview, closePreview } from '../../src/assay/web/static/findings-preview.js';
import { badges, evidenceCard } from '../../src/assay/web/static/finding-page.js';

const css = (name) => readFileSync(new URL('../../src/assay/web/static/' + name, import.meta.url), 'utf8');
const sc = (over) => ({ id: 's', kind: 'supply-chain', severity: 'medium', title: 't', sources: [{ tool: 'supply-chain' }], references: {}, location: {}, ...over });
const sections = (f, extra = {}) => teachingSections({ finding: f, group: null, fixes: null, ...extra });
const keysOf = (f, id) => (sections(f).find((s) => s.id === id) || { items: [] }).items.filter((i) => i.type === 'key').map((i) => i.key);

// ---- 1: the label is its own element, apart from the tool's words -----------------------------

test('P1: a label and the text it labels are separate elements, and the label has its own line', () => {
  installDom();
  setStrings({ td_tool_text: 'Texto da ferramenta, como ela escreveu', td_general: 'Orientação geral', td_title_happened: 'O que aconteceu' });
  const f = sc({ rule_id: 'assay-invisible-unicode', description: 'invisible Unicode in code (U+200B)' });
  const happened = sections(f).find((s) => s.id === 'happened');
  const box = sectionCard(happened);
  const paragraphs = box.byClass('td-text');
  assert.ok(paragraphs.length >= 2);
  const fromTool = paragraphs.find((p) => p.byClass('td-body')[0].textContent === 'invisible Unicode in code (U+200B)');
  assert.ok(fromTool, 'the tool text is alone in its own body element');
  for (const p of paragraphs) {
    const tags = p.byClass('td-tag');
    assert.ok(tags.length >= 1);
    assert.equal(p.byClass('td-body').length, 1);
    // no bare text node sits next to the label: every piece of text is inside a tag or the body
    assert.deepEqual(p.children.filter((c) => c.nodeType === 3), []);
    for (const tag of tags) assert.ok(!p.byClass('td-body')[0].textContent.includes(tag.textContent));
  }
  assert.equal(fromTool.byClass('td-tag')[0].textContent, 'Texto da ferramenta, como ela escreveu');
  // the stylesheet puts every label on a line of its own (not only the general one)
  assert.match(css('finding.css'), /\.td-text \.td-tag \{[^}]*display: (table|block)/);
});

// ---- 2: supply-chain rules ---------------------------------------------------------------------

test('P2: each supply-chain rule id has its own attack, fix and prevent keys', () => {
  assert.ok(SC_RULES.length >= 40);
  const seen = new Set();
  for (const rule of [...SC_RULES, 'MAL-2024-1234', 'GHSA-aaaa-bbbb-cccc', 'guarddog-npm-install-script']) {
    const f = sc({ rule_id: rule });
    const slug = scSlug(rule);
    assert.ok(slug, rule);
    for (const part of ['attack', 'fix', 'prevent']) {
      const key = 'td_sc_' + slug + '_' + part;
      assert.ok(keysOf(f, part).includes(key), rule + ' ' + part);
      if (SC_RULES.includes(rule)) assert.ok(!seen.has(key), 'shared key ' + key);
      seen.add(key);
    }
    // the kind's blanket text is replaced, not shown next to it
    assert.ok(!keysOf(f, 'attack').includes('td_attack_supply_chain'));
  }
});

test('P2: an unknown supply-chain rule falls back to the neutral text of the kind', () => {
  const f = sc({ rule_id: 'assay-some-future-rule' });
  assert.equal(scSlug('assay-some-future-rule'), null);
  assert.deepEqual(keysOf(f, 'attack'), ['td_attack_supply_chain']);
  assert.deepEqual(keysOf(f, 'prevent'), ['td_prevent_supply_chain']);
  assert.deepEqual(keysOf(sc({}), 'attack'), ['td_attack_supply_chain']);
});

test('P2: a rule text applies to supply-chain findings only', () => {
  const f = { ...sc({ rule_id: 'assay-bidi-unicode' }), kind: 'sast', sources: [{ tool: 'semgrep' }] };
  assert.ok(!keysOf(f, 'attack').some((k) => k.startsWith('td_sc_')));
});

// ---- 3: references ------------------------------------------------------------------------------

test('P3: the same advisory under two labels is one reference row', () => {
  const f = { references: { cve: 'GHSA-6q48-6c7w-9gw2', advisory: 'GHSA-6q48-6c7w-9gw2', cwe: [] } };
  assert.deepEqual(referenceList(f, null), [['ref_ghsa', 'GHSA-6q48-6c7w-9gw2']]);
  const g = { references: { cve: 'CVE-2024-1', advisory: 'GHSA-x', cwe: ['CWE-79', 'CWE-79'] } };
  assert.equal(referenceList(g, { cwe: ['CWE-79'] }).length, 3);
});

test('P3: links are one per URL across the intel links and the tool references', () => {
  const intel = [{ kind: 'ghsa', id: 'GHSA-1', url: 'https://github.com/advisories/GHSA-1' },
    { kind: 'osv', id: 'GHSA-1', url: 'https://github.com/advisories/GHSA-1/' }];
  const out = distinctLinks(intel, ['https://github.com/advisories/GHSA-1', 'https://example.org/a', 'https://example.org/a']);
  assert.deepEqual(out.links.map((l) => l.url), ['https://github.com/advisories/GHSA-1']);
  assert.deepEqual(out.urls, ['https://example.org/a']);
  const f = { id: 'x', kind: 'sca', severity: 'high', title: 't', sources: [{ tool: 'trivy' }], references: { cwe: [] }, location: {},
    intel: { status: 'ok', canonical: 'GHSA-1', links: intel, cvss: [], aliases: [] } };
  const refs = sections(f, { tool: { references: ['https://github.com/advisories/GHSA-1'] } }).find((s) => s.id === 'references').items[0];
  assert.equal(refs.links.length, 1);
  assert.equal(refs.urls.length, 0);
});

// ---- 4: one state label -------------------------------------------------------------------------

test('P4: the drawer and the page show the state with the same text and case', () => {
  installDom();
  setStrings({ fstate_needs_validation: 'precisa validar', severity_high: 'alta', kind_sast: 'Código (SAST)', preview_label: 'p', close: 'x' });
  const shown = new Set();
  document.body = { appendChild: (el) => shown.add(el) };
  FakeElement.prototype.remove = function remove() { shown.delete(this); };
  const ctx = { api: () => new Promise(() => {}), current: 'r', go() {}, ask() {} };
  const api = openPreview(ctx, { id: 'f1', severity: 'high', state: 'needs_validation', title: 'T', where: 'a:1', kind: 'sast', tools: [], cwe: [], attack: [] });
  const drawer = api.el.byClass('state-pill')[0].textContent;
  closePreview();
  const page = badges({ severity: 'high', state: 'needs_validation', kind: 'sast', sources: [] }, null).byClass('state-chip')[0].textContent;
  assert.equal(drawer, 'precisa validar');
  assert.equal(page, drawer);
  assert.equal(stateLabel('needs_validation'), drawer);
});

test('P4: no stylesheet changes the case of a state label', () => {
  for (const file of ['enterprise.css', 'table.css', 'finding.css']) {
    for (const m of css(file).matchAll(/([^{}]*\.state-(?:pill|chip)[^{}]*)\{([^}]*)\}/g)) {
      assert.ok(!/text-transform/.test(m[2]), file + ': ' + m[1].trim());
    }
  }
});

// ---- 5: evidence -------------------------------------------------------------------------------

test('P5: with nothing recorded and nothing computed the evidence card says one thing', () => {
  installDom();
  setStrings({ evidence_none: 'Nenhuma evidência registrada', ev_none: 'Evidência não calculada para esta execução', sec_evidence: 'Evidência' });
  const f = { id: 'x', kind: 'sast', severity: 'high', title: 't', references: {}, location: {} };
  assert.deepEqual(evidenceNotes(f, null, null), ['evidence_none']);
  const { box } = evidenceCard(f, null);
  const notes = box.byClass('muted').map((p) => p.textContent);
  assert.deepEqual(notes, ['Nenhuma evidência registrada']);
  assert.ok(!box.textContent.includes('não calculada'));
});

test('P5: a recorded text with no computed block keeps both facts, each once', () => {
  const f = { id: 'x', kind: 'sast', references: {}, location: {}, evidence: 'the tool said so' };
  assert.deepEqual(evidenceNotes(f, null, null), ['ev_none']);
  assert.deepEqual(evidenceNotes({ ...f, evidence: undefined }, null, { proof: 'reflected' }), ['ev_none']);
  assert.deepEqual(evidenceNotes({ ...f, grounding: { advisory: { status: 'ok', confidence: 'high', gaps: [] } } }, null, null), []);
});

test('P2: advisory ids and GuardDog rules pick their own text', () => {
  assert.equal(scSlug('MAL-2024-1'), 'advisory_mal');
  assert.equal(scSlug('GHSA-aaaa-bbbb-cccc'), 'advisory_vuln');
  assert.equal(scSlug('OSV-2024-1'), 'advisory_vuln');
  // a GHSA id can be a malware advisory: the finding's own words decide
  const mal = { title: 'left-pad 1.0.0 is a known-malicious version (GHSA-aaaa-bbbb-cccc)' };
  assert.equal(scSlug('GHSA-aaaa-bbbb-cccc', mal), 'advisory_mal');
  assert.equal(scSlug('GHSA-aaaa-bbbb-cccc', { evidence: 'Malware in left-pad' }), 'advisory_mal');
  assert.equal(scSlug('OSV-2024-1', mal), 'advisory_mal');
  assert.equal(scSlug('GHSA-aaaa-bbbb-cccc', { title: 'action a/b is in a published advisory (GHSA-aaaa-bbbb-cccc)' }), 'advisory_vuln');
  assert.ok(keysOf(sc({ rule_id: 'GHSA-aaaa-bbbb-cccc', ...mal }), 'attack').includes('td_sc_advisory_mal_attack'));
  const cases = {
    'guarddog-threat-runtime-obfuscation-unicode': 'guarddog_unicode',
    'guarddog-threat-runtime-obfuscation-base64exec': 'guarddog_obfuscation',
    'guarddog-threat-network-exfil-messenger': 'guarddog_exfil',
    'guarddog-threat-runtime-environment-read': 'guarddog_exfil',
    'guarddog-threat-npm-preinstall-script': 'guarddog_exec',
    'guarddog-threat-process-download-exec': 'guarddog_exec',
    'guarddog-typosquatting': 'guarddog_identity',
    'guarddog-bundled_binary': 'guarddog_supply',
    'guarddog-threat-npm-http-dependency': 'guarddog_supply',
    'guarddog-threat-filesystem-destruction': 'guarddog',
  };
  for (const [rule, slug] of Object.entries(cases)) assert.equal(guarddogSlug(rule), slug, rule);
});

test('P2: a GuardDog hit in a test path says so, and the rule text replaces the generic fix line', () => {
  const f = sc({ rule_id: 'guarddog-threat-runtime-obfuscation-unicode', location: { file: 'pkg/tests/test_x.py' } });
  assert.ok(keysOf(f, 'fix').includes('td_sc_guarddog_test_note'));
  const g = sc({ rule_id: 'guarddog-threat-runtime-obfuscation-unicode', location: { file: 'pkg/src/x.py' } });
  assert.ok(!keysOf(g, 'fix').includes('td_sc_guarddog_test_note'));
  const group = { fix: { text: 'revise o arquivo apontado', url: null } };
  const items = teachingSections({ finding: g, group, fixes: null }).find((s) => s.id === 'fix').items;
  assert.ok(!items.some((i) => i.type === 'text' && i.text === 'revise o arquivo apontado'));
  const unknown = teachingSections({ finding: sc({ rule_id: 'assay-future' }), group, fixes: null }).find((s) => s.id === 'fix');
  assert.ok(unknown.items.some((i) => i.text === 'revise o arquivo apontado'));
});
