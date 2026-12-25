// cve-enrichment S2 (criteria 26, 28): the report script and the finding page model, run in Node
// with the fake DOM. Every fetched text must land as text, a link only from an official https URL.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

import { installDom } from './fake-dom.mjs';
import { officialAnchor } from '../../src/assay/web/static/official-link.js';
import { intelBlock, intelEmpty, isOfficialUrl } from '../../src/assay/web/static/finding-model.js';

const REPORT = new URL('../../src/assay/report/assets/report.js', import.meta.url);

const UI = new Proxy({}, { get: (_t, k) => ({
  intel: 'Vulnerability data', intel_kev: 'KEV due {day}', intel_kev_nodue: 'KEV', intel_ransom: 'ransom',
  intel_epss: 'EPSS {n}% (percentile {p}%)', intel_cvss: 'CVSS {score} {severity}',
  intel_fixed: 'fixed in {versions}', intel_affected: 'affected: {value}', intel_asof: 'as of {day}',
  intel_old: 'data {n} days old', intel_withdrawn: 'withdrawn', same_title: 'Same advisory',
  same_tail: 'in {package}@{version}: reported by {tools}',
}[k] || String(k)) });

function block(extra = {}) {
  return Object.assign({
    status: 'found', canonical: 'CVE-2021-44228', as_of: '2026-11-21',
    links: [
      { kind: 'nvd', id: 'CVE-2021-44228', url: 'https://nvd.nist.gov/vuln/detail/CVE-2021-44228' },
      { kind: 'cve', id: 'CVE-2021-44228', url: 'https://www.cve.org/CVERecord?id=CVE-2021-44228' },
    ],
    cvss: [{ score: 10, severity: 'critical', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H' }],
    kev: { listed: true, due: '2021-12-24', ransomware: 'known' },
    epss: { score: 0.94358, percentile: 0.99967 }, fixed_in: [{ package: 'x', versions: ['2.15.0'] }],
    affected_check: 'yes', cwe_names: {}, same_as: [],
  }, extra);
}

function render(intel, same) {
  const root = installDom();
  const data = {
    lang: 'en', ui: UI, limit: 50,
    header: { target: 't', commit: null, date: 'd', exit_code: 0, exit_reason: 'x' },
    counts: { severity: {}, kind: { sca: 1 }, total: 1 }, coverage: [],
    groups: [{
      key: 'k', kind: 'sca', severity: 'low', title: 'g', rule_id: 'r', count: 1, tools: ['trivy'],
      fix: { text: 'f' }, extra: [],
      occurrences: [{ id: 'a'.repeat(16), severity: 'low', state: 'confirmed', title: 'o', where: 'w', tools: ['trivy'], intel }],
    }],
  };
  if (same) data.same_advisory = same;
  const fn = new Function('document', 'window', fs.readFileSync(REPORT, 'utf8') + '\nreturn renderReport;');
  fn(globalThis.document, globalThis.window)(root, data);
  return root;
}

const text = (root) => root.textContent;

test('report intel card shows the KEV badge with the due date, CVSS, EPSS, fix and affected', () => {
  const root = render(block());
  const t = text(root);
  assert.match(t, /KEV due 2021-12-24/);
  assert.match(t, /CVSS 10 critical CVSS:3\.1\/AV:N/);
  assert.match(t, /EPSS 94% \(percentile 100%\)/);
  assert.match(t, /fixed in 2\.15\.0/);
  assert.match(t, /affected: yes/);
  assert.match(t, /as of 2026-11-21/);
  const anchors = root.byTag('a');
  assert.equal(anchors.length, 1); // one anchor per id: the NVD page for a CVE
  for (const a of anchors) assert.equal(a.getAttribute('rel'), 'noopener noreferrer');
});

test('report intel stale status says how old the data is', () => {
  const t = text(render(block({ status: 'offline_stale', age_days: 9 })));
  assert.match(t, /data 9 days old/);
  assert.doesNotMatch(text(render(block())), /days old/);
});

test('report intel text is inserted as text, a bad url is not a link', () => {
  const evil = '<img src=x onerror=alert(1)>';
  const root = render(block({
    summary: evil,
    links: [{ kind: 'nvd', id: 'CVE-2021-44228', url: 'javascript:alert(1)' }],
  }));
  assert.ok(text(root).includes(evil));
  assert.equal(root.byTag('img').length, 0);
  assert.equal(root.byTag('a').length, 0);
});

test('report same-advisory row names the sources', () => {
  const root = render(block(), [{
    canonical: 'CVE-2021-44228', links: [block().links[0]], package: 'log4j', version: '2.14.1',
    tools: ['trivy', 'supply-chain', 'github'], findings: [{ id: '1', severity: 'low' }, { id: '2', severity: 'critical' }, { id: '3', severity: 'high' }],
  }]);
  assert.match(text(root), /in log4j@2\.14\.1: reported by trivy, supply-chain, github/);
});

test('finding page model: only https on the five official hosts becomes an anchor', () => {
  assert.equal(isOfficialUrl('https://nvd.nist.gov/vuln/detail/CVE-2021-44228'), true);
  assert.equal(isOfficialUrl('javascript:alert(1)'), false);
  assert.equal(isOfficialUrl('http://nvd.nist.gov/x'), false);
  assert.equal(isOfficialUrl('https://evil.example/x'), false);
  const got = intelBlock({ intel: block({ links: [
    { kind: 'nvd', id: 'CVE-2021-44228', url: 'javascript:alert(1)' },
    { kind: 'cve', id: 'CVE-2021-44228', url: 'https://www.cve.org/CVERecord?id=CVE-2021-44228' },
  ] }) });
  assert.deepEqual(got.links.map((l) => l.anchor), [false, true]);
});

test('finding page model: empty state only for a finding with ids and no intel', () => {
  assert.equal(intelBlock({ kind: 'sca' }), null);
  assert.equal(intelEmpty({ kind: 'sca', references: { cve: 'CVE-2021-44228' } }), true);
  assert.equal(intelEmpty({ kind: 'supply-chain', references: { advisory: 'GHSA-jfh8-c2jp-5v3q' } }), true);
  assert.equal(intelEmpty({ kind: 'sca', references: { cve: null, cwe: [] } }), false);
  assert.equal(intelEmpty({ kind: 'sast', references: { cwe: ['CWE-79'] }, rule_id: 'x' }), false);
  assert.equal(intelEmpty({ kind: 'sca', references: { cve: 'CVE-1-1' }, intel: block() }), false);
});

test('official link: an anchor only for https on an official host, with rel noopener noreferrer', () => {
  installDom();
  const good = officialAnchor({ id: 'CVE-2021-44228', url: 'https://nvd.nist.gov/vuln/detail/CVE-2021-44228' }, 'x');
  assert.equal(good.getAttribute('rel'), 'noopener noreferrer');
  assert.equal(good.getAttribute('target'), '_blank');
  assert.equal(good.textContent, 'CVE-2021-44228');
  for (const url of ['javascript:alert(1)', 'http://nvd.nist.gov/x', 'https://evil.example/x', 'data:text/html,x']) {
    assert.equal(officialAnchor({ id: 'x', url }), null, url);
  }
});

test('official link: userinfo, a port and a path outside the host\'s link prefix are not anchors', () => {
  const good = [
    'https://nvd.nist.gov/vuln/detail/CVE-2021-44228',
    'https://www.cve.org/CVERecord?id=CVE-2021-44228',
    'https://github.com/advisories/GHSA-jfh8-c2jp-5v3q',
    'https://osv.dev/vulnerability/GHSA-jfh8-c2jp-5v3q',
    'https://cwe.mitre.org/data/definitions/79.html',
  ];
  for (const url of good) assert.equal(isOfficialUrl(url), true, url);
  const bad = [
    'https://user:pw@nvd.nist.gov/vuln/detail/CVE-2021-44228',
    'https://user@nvd.nist.gov/vuln/detail/CVE-2021-44228',
    'https://nvd.nist.gov:8443/vuln/detail/CVE-2021-44228',
    'https://github.com/login/oauth/authorize?client_id=x',
    'https://github.com/advisories',
    'https://github.com/evil/repo',
    'https://nvd.nist.gov/',
    'https://nvd.nist.gov/vuln/detail/../../login',
    'https://nvd.nist.gov/vuln/detail/%2e%2e/login',
    'https://osv.dev/',
    'https://www.cve.org/',
    'https://cwe.mitre.org/index.html',
  ];
  for (const url of bad) assert.equal(isOfficialUrl(url), false, url);
  installDom();
  assert.equal(officialAnchor({ id: 'x', url: bad[0] }), null);
});
