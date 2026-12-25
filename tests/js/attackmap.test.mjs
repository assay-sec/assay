// attack-map S1: the ATT&CK card of the finding page, run in Node with the fake DOM.
import test from 'node:test';
import assert from 'node:assert/strict';

import { installDom } from './fake-dom.mjs';
import { setStrings } from '../../src/assay/web/static/i18n.js';
import { attackMapCard } from '../../src/assay/web/static/attackmap-card.js';
import { attackTechniques, techniqueUrl } from '../../src/assay/web/static/attackmap-model.js';
import { isOfficialUrl } from '../../src/assay/web/static/finding-model.js';

setStrings(new Proxy({}, { get: (_t, k) => (typeof k === 'string' ? k : ''), has: () => false }));

const T = [
  { id: 'T1190', name: 'Exploit Public-Facing Application', tactics: ['initial-access'], capec: ['CAPEC-66'] },
  { id: 'T1059.007', name: 'JavaScript', tactics: ['execution'], capec: ['CAPEC-63'] },
];

test('technique pages are rebuilt from the id and allowed', () => {
  assert.equal(techniqueUrl('T1190'), 'https://attack.mitre.org/techniques/T1190/');
  assert.equal(techniqueUrl('T1059.007'), 'https://attack.mitre.org/techniques/T1059/007/');
  assert.equal(techniqueUrl('javascript:1'), null);
  assert.ok(isOfficialUrl(techniqueUrl('T1190')));
  assert.ok(!isOfficialUrl('https://attack.mitre.org/login'));
});

test('a bad technique is dropped by the model', () => {
  assert.equal(attackTechniques({ attack_techniques: [{ id: 'x', name: 'y' }] }).length, 0);
  assert.equal(attackTechniques({}).length, 0);
});

test('the card shows id, name, tactic and the CAPEC pattern; none without techniques', () => {
  assert.equal(attackMapCard({}), null);
  installDom();
  const text = attackMapCard({ attack_techniques: T }).textContent;
  for (const part of ['T1190', 'Exploit Public-Facing Application', 'Initial access', 'T1059.007', 'attackmap_via']) {
    assert.ok(text.includes(part), part);
  }
});

import { renderAttackMap, findingIdsOf } from '../../src/assay/web/static/attackmap-view.js';
import { parseHash, buildHash } from '../../src/assay/web/static/router.js';
import { NAV_ITEMS } from '../../src/assay/web/static/shell-model.js';

const MATRIX = {
  run: 'r1', computed: 'scan', unmapped: 1, no_cwe: 2,
  tactics: [
    { tactic: 'initial-access', name: 'Initial Access', techniques: [{ id: 'T1190', name: 'Exploit Public-Facing Application', count: 2, finding_ids: ['a', 'b'] }] },
    { tactic: 'execution', name: 'Execution', techniques: [{ id: 'T1059.007', name: 'JavaScript', count: 1, finding_ids: ['c'] }] },
  ],
};

test('the view is routed, listed and keeps the technique filter in the hash', () => {
  assert.equal(parseHash('#/attack?run=r1').view, 'attack');
  assert.ok(NAV_ITEMS.some((i) => i.id === 'attack' && i.label === 'nav_attack'));
  assert.equal(parseHash('#/findings?technique=T1190').params.technique, 'T1190');
  assert.ok(buildHash('findings', null, { technique: 'T1190' }).includes('technique=T1190'));
});

test('the matrix shows tactic columns with technique rows and counts; a click opens the findings', () => {
  const root = installDom();
  const went = [];
  renderAttackMap({ el: root, data: MATRIX, go: (v, p) => went.push([v, p]) });
  for (const part of ['Initial access', 'T1190 Exploit Public-Facing Application', 'Execution', 'T1059.007 JavaScript', 'attackview_totals']) {
    assert.ok(root.textContent.includes(part), part);
  }
  const find = (node) => (String(node.className || '').includes('attack-tech') ? [node] : (node.children || []).flatMap(find));
  const rows = find(root);
  assert.equal(rows.length, 2);
  rows[0].click();
  assert.deepEqual(went[0], ['findings', { technique: 'T1190' }]);
});

test('an empty matrix is the empty state', () => {
  const root = installDom();
  renderAttackMap({ el: root, data: { tactics: [], unmapped: 0, no_cwe: 0 }, go: () => {} });
  assert.ok(root.textContent.includes('attackview_empty'));
});

test('the ids of a technique come from the matrix', () => {
  assert.deepEqual([...findingIdsOf(MATRIX, 'T1190')], ['a', 'b']);
  assert.equal(findingIdsOf(MATRIX, 'T9999').size, 0);
});

test('an installed map that links nothing says so on the card', () => {
  installDom();
  const none = attackMapCard({}, { state: 'none_linked', cwe: ['CWE-79'] });
  assert.ok(none.textContent.includes('attackmap_none_linked'));
  assert.ok(attackMapCard({}, { state: 'no_cwe' }).textContent.includes('attackmap_no_cwe'));
  assert.equal(attackMapCard({}, null), null);
});
