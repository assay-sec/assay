import test from 'node:test';
import assert from 'node:assert/strict';
import {
  cutText, drawerSummary, fixItemFor, packageFacts, previewStart, previewStep, SECTION_ORDER, teachCwe, teachingSections, whyItems,
} from '../../src/assay/web/static/finding-details-model.js';
import { keepOnNavigate } from '../../src/assay/web/static/layout.js';

const marsdb = {
  id: 'aebdcc73a7126e75', kind: 'image', severity: 'critical', title: 'Command Injection in marsdb',
  sources: [{ tool: 'trivy' }], references: { cve: 'GHSA-5mrr-rgp6-x4gr', cwe: [] },
  location: { image: 'bkimminich/juice-shop:v20.4.0', target: 'Node.js', package: 'marsdb', installed_version: '0.6.11', fixed_version: null },
};
const marsGroup = { fix: { text: 'nenhuma versão corrigida publicada; veja GHSA-5mrr-rgp6-x4gr' }, cwe: [], guide: null };
const marsPriority = { why: [{ factor: 'severity', text: 'severity critical' }, { factor: 'nofix', text: 'no fixed version known' },
  { factor: 'base-image', text: 'image package without a fix: capped at 30' }] };

const crypto = {
  id: '1aacd0edbdf30a9b', kind: 'image', severity: 'critical', title: 'crypto-js: Insufficient Entropy', sources: [{ tool: 'trivy' }],
  references: { cwe: ['CWE-331'] },
  location: { image: 'img', package: 'crypto-js', installed_version: '3.3.0', fixed_version: '4.0.0', path: 'package.json' },
};

const hunter = {
  id: '5fbda7ce27e02e07', kind: 'dast', severity: 'high', title: 'SQL injection in GET /rest/products/search via parameter q',
  sources: [{ tool: 'hunter' }], references: { cwe: ['CWE-89'] }, location: { method: 'GET', url: 'http://t/rest', param: 'q' },
  evidence: 'The q parameter is concatenated into a SQL query.',
};

const ids = (sections) => sections.map((s) => s.id);
const item = (sections, id, type) => ((sections.find((s) => s.id === id) || { items: [] }).items.find((i) => i.type === type));

test('sections come in the plan order and only when they have content', () => {
  const s = teachingSections({ finding: marsdb, group: marsGroup, priority: marsPriority, fixes: null });
  assert.deepEqual(ids(s), SECTION_ORDER.filter((id) => ids(s).includes(id)));
  assert.deepEqual(ids(s), ['happened', 'attack', 'impact', 'fix', 'prevent', 'packages', 'references']);
  const bare = teachingSections({ finding: { kind: 'unknown', location: {}, references: {} }, group: null });
  assert.deepEqual(bare, []);
  for (const section of s) assert.ok(section.items.length > 0);
});

test('a container finding with a fixed version shows installed and fixed in packages and the upgrade first', () => {
  const s = teachingSections({ finding: crypto, group: { fix: { text: 'atualize crypto-js de 3.3.0 para 4.0.0' }, cwe: [] }, fixes: null });
  const pkg = item(s, 'packages', 'package');
  assert.equal(pkg.installed, '3.3.0');
  assert.equal(pkg.fixed, '4.0.0');
  assert.equal(s.find((x) => x.id === 'fix').items[0].text, 'atualize crypto-js de 3.3.0 para 4.0.0');
  assert.equal(s.find((x) => x.id === 'fix').items.filter((i) => i.key === 'td_fix_upgrade').length, 0, 'no second upgrade line when the text has it');
});

test('without a group fix text the upgrade line is written from the package', () => {
  const s = teachingSections({ finding: crypto, group: { fix: null, cwe: [] }, fixes: null });
  const up = item(s, 'fix', 'key');
  assert.equal(up.key, 'td_fix_upgrade');
  assert.deepEqual(up.vars, { package: 'crypto-js', installed: '3.3.0', fixed: '4.0.0' });
});

test('no fixed version: packages show none and the fix says to replace, never an invented version', () => {
  const s = teachingSections({ finding: marsdb, group: marsGroup, fixes: null });
  const pkg = item(s, 'packages', 'package');
  assert.equal(pkg.installed, '0.6.11');
  assert.equal(pkg.fixed, null);
  const fix = s.find((x) => x.id === 'fix').items;
  assert.equal(fix[0].text, marsGroup.fix.text);
  assert.ok(fix.some((i) => i.key === 'td_fix_nofix' && i.general));
});

test('the remediation item adds fix version, major bump, carried by and direct or transitive', () => {
  const fixes = [
    { package: 'crypto-js', installed_version: '3.3.0', path: 'other', fix_version: '4.0.0', major_bump: false, carried_by: null, direct: true, fixes: ['a'] },
    { package: 'crypto-js', installed_version: '3.3.0', path: 'package.json', fix_version: '4.2.0', major_bump: true, carried_by: 'express', direct: false, fixes: ['a', 'b'] },
  ];
  assert.equal(fixItemFor(crypto, fixes).path, 'package.json', 'the same lockfile path wins');
  const facts = packageFacts(crypto, fixItemFor(crypto, fixes));
  const rows = Object.fromEntries(facts.rows);
  assert.equal(rows.td_pkg_relation, 'transitive');
  assert.equal(rows.td_pkg_carried_by, 'express');
  assert.equal(rows.td_pkg_closes, '2');
  assert.deepEqual(facts.lines, [{ key: 'td_pkg_major' }]);
  const s = teachingSections({ finding: crypto, group: { fix: { text: 'x 4.0.0' }, cwe: [] }, fixes });
  assert.ok(s.find((x) => x.id === 'fix').items.some((i) => i.key === 'td_pkg_major'));
  assert.equal(fixItemFor(crypto, null), null, 'an unreachable fixes list is no error');
  assert.equal(fixItemFor({ location: { package: 'zz', installed_version: '1' } }, fixes), null);
});

test('the fix version of the remediation item counts when the finding has none', () => {
  const f = { ...marsdb, location: { ...marsdb.location } };
  const fixes = [{ package: 'marsdb', installed_version: '0.6.11', fix_version: '0.7.0', major_bump: false, fixes: [], direct: true }];
  const pkg = item(teachingSections({ finding: f, group: marsGroup, fixes }), 'packages', 'package');
  assert.equal(pkg.fixed, '0.7.0');
});

test('a hunter finding starts with its account marked not verified and teaches the CWE', () => {
  const s = teachingSections({ finding: hunter, group: { fix: { text: 'cwe' }, cwe: ['CWE-89'] }, priority: { why: [] } });
  const lead = s.find((x) => x.id === 'happened').items[0];
  assert.equal(lead.text, hunter.evidence);
  assert.equal(lead.unverified, true);
  assert.equal(s.find((x) => x.id === 'attack').items[0].key, 'td_attack_cwe_89');
  assert.equal(s.find((x) => x.id === 'prevent').items[0].key, 'td_prevent_cwe_89');
  assert.equal(teachCwe({ references: { cwe: ['CWE-1'] } }, { cwe: ['CWE-78'] }), '78');
  assert.equal(teachCwe({ references: { cwe: [] } }, null), null);
});

test('a narrated attack is shown with its input, preconditions and payload, and says it is not run', () => {
  const f = { ...hunter, evidence: undefined, attack: { status: 'unverified', scenario: { preconditions: ['logged in'], attacker_input: 'a crafted name', example_payload: "' OR 1=1", effect: 'reads every row', fix: 'bind it' } } };
  const s = teachingSections({ finding: f, group: null });
  const attack = s.find((x) => x.id === 'attack').items;
  assert.equal(attack[0].text, 'a crafted name');
  assert.deepEqual(attack.find((i) => i.type === 'list').items, ['logged in']);
  assert.equal(attack.find((i) => i.mono).text, "' OR 1=1");
  assert.equal(attack.at(-1).key, 'td_attack_unverified');
  assert.equal(s.find((x) => x.id === 'impact').items[0].text, 'reads every row');
});

test('a tool record adds its description, solution and references (ZAP)', () => {
  const zap = { id: 'z', kind: 'dast', severity: 'medium', title: 'CSP', sources: [{ tool: 'zap' }], references: { cwe: ['CWE-693'] }, location: {} };
  const tool = { description: 'CSP is a layer.', solution: 'Set the header.', references: ['https://content-security-policy.com/'] };
  const s = teachingSections({ finding: zap, group: { fix: { text: 'regra' }, cwe: [] }, tool });
  assert.equal(s.find((x) => x.id === 'happened').items[0].text, 'CSP is a layer.');
  assert.ok(s.find((x) => x.id === 'fix').items.some((i) => i.text === 'Set the header.'));
  assert.deepEqual(item(s, 'references', 'refs').urls, ['https://content-security-policy.com/']);
});

test('intel adds CVSS, EPSS and KEV rows to the impact', () => {
  const f = { ...crypto, intel: { status: 'ok', canonical: 'CVE-1', cvss: [{ score: 9.8, severity: 'CRITICAL', vector: 'V' }], epss: { score: 0.97, percentile: 0.99 }, kev: { due: '2026-01-01' }, links: [{ kind: 'cve', id: 'CVE-1', url: 'https://nvd.nist.gov/vuln/detail/CVE-1' }] } };
  const rows = item(teachingSections({ finding: f, group: null }), 'impact', 'rows').rows;
  assert.deepEqual(rows[0], ['intel_cvss', '9.8 CRITICAL V']);
  assert.deepEqual(rows[1][1], { key: 'intel_epss_value', vars: { score: 97, percentile: 99 } });
  assert.equal(rows[2][1].key, 'intel_kev_listed');
  assert.equal(item(teachingSections({ finding: f, group: null }), 'references', 'refs').links.length, 1);
});

test('priority reasons become keys with their values and a noise reason is left out', () => {
  const w = whyItems({ why: [{ factor: 'severity' }, { factor: 'fix', text: 'a fixed version exists (4.0.0)' }, { factor: 'epss', text: 'EPSS 0.97 (0.5 or more)' },
    { factor: 'base-image', text: 'image package without a fix: capped at 30' }, { factor: 'noise', text: 'x' }, { factor: 'other', text: 'raw words' }] }, { severity: 'high' }, { major_bump: false });
  assert.deepEqual(w.map((x) => x.key || x.text), ['td_why_severity', 'td_why_fix', 'td_why_epss', 'td_why_base_image', 'raw words']);
  assert.equal(w[0].vars.severity, 'high');
  assert.equal(w[1].vars.fix, '4.0.0');
  assert.equal(w[2].vars.text, 'EPSS 0.97');
  assert.equal(w[3].vars.cap, '30');
});

test('the drawer summary of a scan finding without evidence is never empty', () => {
  const s = drawerSummary({ finding: marsdb, group: marsGroup, priority: marsPriority, fixes: null });
  assert.ok(s.happened.length > 0 && s.happened[0].general);
  assert.equal(s.fix[0].text, marsGroup.fix.text);
  assert.equal(s.why[0].items.length, 3);
});

test('the drawer summary of a hunter finding starts with its evidence text', () => {
  const s = drawerSummary({ finding: hunter, group: { fix: { text: 'cwe' }, cwe: [] }, priority: { why: [] } });
  assert.equal(s.happened[0].text, hunter.evidence);
});

test('cutText cuts at a word at 600 characters and marks it', () => {
  const long = 'word '.repeat(300);
  const cut = cutText(long);
  assert.ok(cut.endsWith('…'));
  assert.ok(cut.length <= 601);
  assert.ok(!/wor…$/.test(cut));
  assert.equal(cutText('short'), 'short');
  assert.equal(cutText(null), '');
});

test('an unpinned supply-chain reference shows its version as a fact, not as installed-to-fixed, and no upgrade advice', () => {
  const sc = { id: 's', kind: 'supply-chain', severity: 'medium', title: 'Action not pinned', sources: [{ tool: 'supply-chain' }], references: { cwe: [] },
    location: { path: '.github/workflows/ci.yml', package: 'actions/checkout', version: 'v3', scope: 'ci' } };
  const s = teachingSections({ finding: sc, group: { fix: { text: 'revise o arquivo apontado' }, cwe: [] }, fixes: null });
  const pkg = item(s, 'packages', 'package');
  assert.equal(pkg.installed, null);
  assert.deepEqual(pkg.rows.find((r) => r[0] === 'fact_version'), ['fact_version', 'v3']);
  assert.ok(!s.find((x) => x.id === 'fix').items.some((i) => i.key === 'td_fix_nofix'));
});

test('criterion 1: ask from the drawer closes it and opens the assistant', () => {
  const after = previewStep(previewStart(), 'ask');
  assert.deepEqual(after, { open: false, wide: false, assistant: true });
  const wide = previewStep(previewStep(previewStart(), 'full'), 'ask');
  assert.equal(wide.open, false);
  assert.equal(wide.assistant, true);
});

test('criterion 5: full details toggles the width and back', () => {
  const full = previewStep(previewStart(), 'full');
  assert.equal(full.wide, true);
  assert.equal(full.open, true);
  assert.equal(previewStep(full, 'full').wide, false);
});

test('criterion 6: Esc and close shut the drawer in both sizes; a closed drawer ignores Esc', () => {
  for (const wide of [false, true]) {
    const st = wide ? previewStep(previewStart(), 'full') : previewStart();
    assert.equal(previewStep(st, 'esc').open, false);
    assert.equal(previewStep(st, 'close').open, false);
  }
  const asked = previewStep(previewStart(), 'ask');
  assert.deepEqual(previewStep(asked, 'esc'), asked); // the next Esc belongs to the assistant
});

test('criterion 7: a drawer whose detail failed still has no sections to draw', () => {
  assert.deepEqual(teachingSections({ finding: null, group: null }), []);
  assert.deepEqual(drawerSummary({ finding: { kind: 'unknown', location: {}, references: {} } }), { happened: [], fix: [], why: [] });
});

test('the drawer summary picks happened, the fix lines and the reasons', () => {
  const sum = drawerSummary({ finding: marsdb, group: marsGroup, priority: marsPriority, fixes: null });
  assert.ok(sum.happened.length > 0 && sum.happened.length <= 2);
  assert.ok(sum.fix.every((i) => i.type === 'text' || i.type === 'key'));
  assert.equal(sum.why[0].type, 'whys');
});

test('P2: the fixed-version reason says "cheap" only when the bump is not major', () => {
  const pri = { why: [{ factor: 'fix', text: 'fix available (4.0.0)' }] };
  const f = { ...crypto };
  const key = (item) => whyItems(pri, f, item)[0].key;
  assert.equal(key({ major_bump: true }), 'td_why_fix_major');
  assert.equal(key({ major_bump: false }), 'td_why_fix');
  assert.equal(key(null), 'td_why_fix_unknown');
  const sections = teachingSections({ finding: f, group: null, priority: pri, fixes: [{ package: 'crypto-js', installed_version: '3.3.0', fix_version: '4.0.0', major_bump: true }] });
  assert.ok(item(sections, 'impact', 'whys').items.some((w) => w.key === 'td_why_fix_major'));
});

test('P5: a chip attached by the user does not stack on the next page, the page chip is left to its page', () => {
  const entries = [
    { chip: { id: 'a' }, fromPage: false, hash: '#/findings' },
    { chip: { id: 'b' }, fromPage: true, hash: '#/finding/b' },
    { chip: { id: 'c' }, fromPage: false, hash: '#/finding/c' },
  ];
  assert.deepEqual(keepOnNavigate(entries, '#/finding/c').map((e) => e.chip.id), ['b', 'c']);
});

test('text taken from the tool is marked so the page can label it', () => {
  const s = teachingSections({ finding: hunter, group: null, tool: { solution: 'Use bound parameters' } });
  assert.equal(item(s, 'happened', 'text').fromTool, true);
  assert.equal(item(s, 'fix', 'text').fromTool, true);
});

test('the CWE text applies to code and request findings only, never to a package or image finding', () => {
  const mk = (kind, tool, cwe) => ({ id: 'x', kind, severity: 'high', title: 't', sources: [{ tool }], references: { cwe: [cwe] }, location: {} });
  const keys = (f, id) => teachingSections({ finding: f, group: { fix: null, cwe: [] }, fixes: null }).find((s) => s.id === id).items.filter((i) => i.type === 'key').map((i) => i.key);
  assert.ok(keys(mk('sca', 'trivy', 'CWE-79'), 'attack').includes('td_attack_sca'));
  assert.ok(!keys(mk('sca', 'trivy', 'CWE-79'), 'attack').includes('td_attack_cwe_79'));
  assert.ok(keys(mk('image', 'trivy', 'CWE-89'), 'prevent').includes('td_prevent_image'));
  assert.ok(!keys(mk('image', 'trivy', 'CWE-89'), 'prevent').includes('td_prevent_cwe_89'));
  assert.ok(keys(mk('sast', 'semgrep', 'CWE-89'), 'attack').includes('td_attack_cwe_89'));
  assert.ok(keys(mk('sast', 'semgrep', 'CWE-89'), 'prevent').includes('td_prevent_cwe_89'));
});
