// The teaching block of a finding (finding-details S1, S2): what happened, how the attack works,
// the impact, how to fix it, how to prevent it, the package facts and the references. Pure rules, no
// DOM: Node proves them (tests/js/finding_details.test.mjs). The result is data; the renderer in
// finding-details.js puts every text in with textContent. A text that is the same for every finding
// of a kind is marked `general` so the page labels it as general guidance, never as a fact about
// this finding.
import { distinctLinks, intelBlock, referenceList } from './finding-model.js';

export const SUMMARY_MAX = 600;
export const GENERAL_KINDS = ['sca', 'image', 'sast', 'secret', 'dast', 'iac', 'supply-chain', 'agent-config', 'license', 'hunter'];
export const CWE_TEACH = ['89', '78', '79', '22', '798'];
export const CWE_KINDS = ['sast', 'dast', 'hunter', 'secret'];
// The supply-chain rules Assay reports and has teaching text for (i18n_supply_chain.py; a test pins
// the list against the rules in the code). A published advisory id (MAL-, GHSA-, OSV-) and a
// GuardDog rule have a text each; any other rule id gets the neutral text of the kind.
export const SC_RULES = [
  'assay-bidi-unicode',
  'assay-invisible-unicode',
  'assay-exfil-discord-webhook',
  'assay-exfil-telegram-bot',
  'assay-exfil-paste-or-capture-host',
  'assay-raw-ip-url',
  'assay-encoded-blob-exec',
  'assay-eval-decoded',
  'assay-hex-escape-string',
  'assay-long-line',
  'assay-composer-obfuscated-php',
  'assay-executable-binary',
  'assay-swift-vendored-binary',
  'assay-nuget-unexpected-binary',
  'assay-swift-plugin-network-exec',
  'assay-pods-script-download-exec',
  'assay-nuget-script-download-exec',
  'assay-nuget-powershell-encoded',
  'assay-jvm-download-exec',
  'assay-jvm-gradle-script-download-exec',
  'assay-jvm-remote-classloader',
  'assay-jvm-define-class-decoded',
  'assay-composer-script-download-exec',
  'assay-composer-plugin-download-exec',
  'assay-pub-build-hook-network-exec',
  'assay-pub-process-network-exec',
  'assay-swift-plugin-secret-read',
  'assay-pods-script-secret-read',
  'assay-nuget-script-secret-read',
  'assay-composer-script-secret-read',
  'assay-composer-plugin-secret-read',
  'assay-pub-secret-read-network',
  'assay-swift-unsafe-flags',
  'unpinned-action',
  'unpinned-image',
  'malicious-version-exists',
  'hash-mismatch',
  'assay-removed-from-registry',
  'dependency-recent-release',
  'dependency-deprecated',
  'dependency-yanked',
  'dependency-stale',
];

// The key slug of a supply-chain rule id, or null when there is no text for it: the id without
// `assay-` and with `_` for `-`, `advisory` for an advisory id, `guarddog` for a GuardDog rule.
// A GHSA- or OSV- id does not say whether the advisory is a vulnerability or malware (GitHub gives
// every advisory type a GHSA id), so when the finding itself says malware or malicious (its title or
// the advisory summary) the malware text is used, as for a MAL- id.
export function scSlug(ruleId, finding) {
  const id = typeof ruleId === 'string' ? ruleId : '';
  if (SC_RULES.includes(id)) return id.replace(/^assay-/, '').replace(/-/g, '_');
  if (/^guarddog-/.test(id)) return guarddogSlug(id);
  if (/^MAL-/i.test(id)) return 'advisory_mal';
  if (/^(GHSA|OSV)-/i.test(id)) {
    const f = finding || {};
    const said = [f.title, f.description, f.evidence].filter((v) => typeof v === 'string').join(' ');
    return /malware|malicious|malicioso/i.test(said) ? 'advisory_mal' : 'advisory_vuln';
  }
  return null;
}

// GuardDog's rule categories (its RULES.md), by what the rule looks for; first match wins. A rule
// that fits none gets the neutral GuardDog text.
const GUARDDOG_CATEGORIES = [
  ['unicode', /unicode/],
  ['obfuscation', /obfuscat|base64|steganograph|pyarmor|hidden-code|dynamic-eval/],
  ['identity', /typosquat|deceptive|email-domain|email_domain|metadata[-_]mismatch|provenance|repository[-_]integrity/],
  ['supply', /dependency|bundled|binary|new[-_]install[-_]script/],
  ['exfil', /exfil|shady-links|environment-read|filesystem-read|keylog|memory|runtime-system-info|enumeration|screencapture/],
  ['exec', /process|install|hook|spawn|loader|execution|setup|autostart|reverse-shell|cryptomining|download/],
];

export function guarddogSlug(ruleId) {
  const name = String(ruleId).replace(/^guarddog-/, '');
  const hit = GUARDDOG_CATEGORIES.find(([, re]) => re.test(name));
  return 'guarddog' + (hit ? '_' + hit[0] : '');
}

// True when a directory of the path is a test directory (the same list as the stage that lowers the
// severity of such a GuardDog hit).
export function inTestPath(path) {
  const parts = String(path || '').replace(/\\/g, '/').split('/').slice(0, -1);
  return parts.some((p) => ['test', 'tests', '__tests__', 'spec'].includes(p));
}

export const SECTION_ORDER = ['happened', 'attack', 'impact', 'fix', 'prevent', 'packages', 'references'];

// The first SUMMARY_MAX characters of a text, cut at a word and marked with an ellipsis.
export function cutText(text, max = SUMMARY_MAX) {
  const s = typeof text === 'string' ? text.trim() : '';
  if (s.length <= max) return s;
  const cut = s.slice(0, max);
  const space = cut.lastIndexOf(' ');
  return (space > max * 0.6 ? cut.slice(0, space) : cut) + '…';
}

// The kind whose general text applies: a finding from the hunter is its own kind.
export function teachKind(finding) {
  const tools = ((finding && finding.sources) || []).map((s) => s.tool);
  if (tools.includes('hunter')) return 'hunter';
  const kind = finding && finding.kind;
  return GENERAL_KINDS.includes(kind) ? kind : null;
}

// The CWE number (a string, "89") the teaching has a text for, from the finding's own references
// first and then the group's; null when none of them has one.
export function teachCwe(finding, group) {
  const all = [...(((finding || {}).references || {}).cwe || []), ...((group && group.cwe) || [])];
  for (const cwe of all) {
    const n = String(cwe).toUpperCase().replace(/^CWE-/, '');
    if (CWE_TEACH.includes(n)) return n;
  }
  return null;
}

// The kinds whose priority reasons about a fixed version, a direct dependency or a base image mean
// something: a finding about a package with an advisory. A supply-chain hit is about a reference or a
// script, never about an advisory version, so those reasons would be false there.
export const VERSION_KINDS = ['sca', 'image'];
const VERSION_FACTORS = ['fix', 'nofix', 'development', 'direct', 'base-image'];

// CWE number -> the category whose text tells how that weakness is attacked (a SAST finding that has
// no text of its own CWE). The numbers are the weaknesses of the CWE pages of each category.
export const CWE_CATEGORY = {
  injection: ['77', '88', '90', '91', '94', '95', '917', '643', '1336'],
  xxe: ['611'],
  crypto: ['326', '327', '328', '329', '330', '331', '338', '916', '759', '760'],
  access: ['284', '285', '287', '306', '639', '862', '863'],
  deserialization: ['502'],
  ssrf: ['918'],
  exposure: ['200', '209', '532'],
};

// The category of the finding's CWEs (see CWE_CATEGORY), or null.
export function cweCategory(finding, group) {
  const all = [...(((finding || {}).references || {}).cwe || []), ...((group && group.cwe) || [])];
  for (const cwe of all) {
    const n = String(cwe).toUpperCase().replace(/^CWE-/, '');
    for (const [cat, list] of Object.entries(CWE_CATEGORY)) if (list.includes(n)) return cat;
  }
  return null;
}

// The tool's own words about an IaC rule (the finding's description or message, else the evidence
// route's tool description), when they say more than the title; '' otherwise.
export function iacRuleText(finding, tool) {
  const f = finding || {};
  for (const v of [f.description, f.message, tool && tool.description]) {
    const text = typeof v === 'string' ? v.trim() : '';
    if (text && text !== f.title) return text;
  }
  return '';
}

// The reasons of the priority in words with their values: [{ key, vars }] for an i18n key
// `td_why_<factor>`; an unknown factor keeps the server's text as `{ text }`.
// `item` is the remediation item of the package (or null): its `major_bump` decides how the
// fixed-version reason reads, because a major bump is not a cheap upgrade.
export function whyItems(priority, finding, item = null) {
  const out = [];
  const kind = (finding || {}).kind;
  const versioned = !kind || VERSION_KINDS.includes(kind); // a finding without a kind is not a heuristic hit
  for (const w of (priority && priority.why) || []) {
    if (!versioned && VERSION_FACTORS.includes(w.factor)) continue;
    const text = String(w.text || '');
    const inParens = (text.match(/\(([^)]*)\)/) || [])[1];
    const num = (text.match(/(\d+)/) || [])[1];
    switch (w.factor) {
      case 'severity': out.push({ key: 'td_why_severity', vars: { severity: (finding || {}).severity } }); break;
      case 'kev': out.push({ key: 'td_why_kev', vars: {} }); break;
      case 'epss': out.push({ key: 'td_why_epss', vars: { text: text.replace(/ \(.*$/, '') } }); break;
      case 'poc': out.push({ key: 'td_why_poc', vars: {} }); break;
      case 'fix': {
        const key = !item ? 'td_why_fix_unknown' : item.major_bump ? 'td_why_fix_major' : 'td_why_fix';
        out.push({ key, vars: { fix: inParens || '' } });
        break;
      }
      case 'nofix': out.push({ key: 'td_why_nofix', vars: {} }); break;
      case 'development': out.push({ key: 'td_why_development', vars: {} }); break;
      case 'direct': out.push({ key: 'td_why_direct', vars: {} }); break;
      case 'base-image': out.push({ key: 'td_why_base_image', vars: { cap: num || '30' } }); break;
      case 'exploited': out.push({ key: 'td_why_exploited', vars: {} }); break;
      case 'noise': break; // the signals card already says it
      default: if (text) out.push({ text });
    }
  }
  return out;
}

// The remediation item (the `fixes` list of GET /api/runs/{run}/fixes) of the finding's package, or
// null: same package and installed version, the same lockfile path preferred when several match.
export function fixItemFor(finding, fixes) {
  const loc = (finding && finding.location) || {};
  const installed = loc.installed_version || loc.version;
  if (!loc.package || !Array.isArray(fixes)) return null;
  const same = fixes.filter((i) => i.package === loc.package && i.installed_version === installed);
  if (!same.length) return null;
  return same.find((i) => loc.path && i.path === loc.path) || same[0];
}

// The package facts as { rows: [[labelKey, value]], lines: [{ key, vars }] }; null when the
// finding names no package.
export function packageFacts(finding, item) {
  const loc = (finding && finding.location) || {};
  if (!loc.package) return null;
  const fixed = loc.fixed_version || (item && item.fix_version) || null;
  // "installed -> fixed" is for a package with versions to compare; a pinned reference of the
  // supply chain only has its version, shown as a plain fact
  const versioned = finding.kind === 'sca' || finding.kind === 'image' || !!fixed;
  const installed = versioned ? loc.installed_version || loc.version || null : null;
  const rows = [['fact_package', String(loc.package)]];
  if (!versioned && loc.version) rows.push(['fact_version', String(loc.version)]);
  const put = (key, value) => { if (value !== undefined && value !== null && value !== '') rows.push([key, String(value)]); };
  put('fact_image', loc.image);
  put('fact_target', finding.kind === 'image' ? loc.target : null);
  put('fact_scope', loc.scope);
  const direct = typeof loc.direct === 'boolean' ? loc.direct : item && typeof item.direct === 'boolean' ? item.direct : null;
  if (direct !== null) rows.push(['td_pkg_relation', direct ? 'direct' : 'transitive']);
  if (Array.isArray(loc.chain) && loc.chain.length) put('fact_chain', loc.chain.join(' › '));
  put('fact_lockfile', loc.path);
  if (item && item.carried_by) put('td_pkg_carried_by', item.carried_by);
  if (item && item.fixes && item.fixes.length) put('td_pkg_closes', item.fixes.length);
  const lines = [];
  if (item && item.major_bump) lines.push({ key: 'td_pkg_major' });
  return { rows, installed, fixed, lines };
}

// The sections that have something to say, in SECTION_ORDER. ctx: { finding, group, occ, priority,
// fixes (list or null), tool (the evidence route's `tool` or null) }. An item is one of:
// { type: 'text', text, general?, unverified?, mono? }, { type: 'key', key, vars, general? },
// { type: 'list', items }, { type: 'rows', rows }, { type: 'whys', items }, { type: 'package', ... },
// { type: 'refs', rows, links, urls }.
export function teachingSections(ctx) {
  const f = ctx.finding || {};
  const group = ctx.group || null;
  const tool = ctx.tool || null;
  const kind = teachKind(f);
  // A CWE text teaches how to write safe code: it fits findings in code or requests, not a vulnerable
  // dependency or image package, whose fix is the upgrade (the kind's own text says so).
  const cwe = CWE_KINDS.includes(kind) ? teachCwe(f, group) : null;
  const sc = kind === 'supply-chain' ? scSlug(f.rule_id, f) : null;
  const out = {};
  const put = (id, item) => { if (item) (out[id] = out[id] || []).push(item); };

  // what happened
  const lead = typeof f.description === 'string' ? f.description.trim() : '';
  const account = typeof f.evidence === 'string' ? f.evidence.trim() : '';
  if (lead && lead !== f.title) put('happened', { type: 'text', text: cutText(lead, 1200), fromTool: true });
  else if (account) put('happened', { type: 'text', text: cutText(account), unverified: kind === 'hunter', fromTool: true });
  else if (tool && typeof tool.description === 'string' && tool.description) put('happened', { type: 'text', text: cutText(tool.description, 1200), fromTool: true });
  if (kind) put('happened', { type: 'key', key: 'td_happened_' + kind.replace('-', '_'), general: true });

  // how the attack works
  const attack = f.attack;
  if (attack && attack.status === 'unverified' && attack.scenario) {
    const s = attack.scenario;
    put('attack', { type: 'text', text: s.attacker_input });
    if (Array.isArray(s.preconditions) && s.preconditions.length) put('attack', { type: 'list', items: s.preconditions.map(String), titleKey: 'attack_pre' });
    if (s.example_payload) put('attack', { type: 'text', text: s.example_payload, mono: true });
    put('attack', { type: 'key', key: 'td_attack_unverified', vars: {}, note: true });
  } else if (cwe) {
    put('attack', { type: 'key', key: 'td_attack_cwe_' + cwe, general: true });
  } else if (kind === 'sast' && cweCategory(f, group)) {
    put('attack', { type: 'key', key: 'td_attack_cat_' + cweCategory(f, group), general: true });
  } else if (sc) {
    put('attack', { type: 'key', key: 'td_sc_' + sc + '_attack', general: true });
  } else if (kind) {
    put('attack', { type: 'key', key: 'td_attack_' + kind.replace('-', '_'), general: true });
    // an IaC rule's own description is the specific part; the neutral text above is the general part
    const said = kind === 'iac' ? iacRuleText(f, tool) : '';
    if (said) put('attack', { type: 'text', text: cutText(said, 1200), fromTool: true });
  }

  // impact
  if (attack && attack.status === 'unverified' && attack.scenario && attack.scenario.effect) {
    put('impact', { type: 'text', text: attack.scenario.effect });
  }
  const item = fixItemFor(f, ctx.fixes);
  const why = whyItems(ctx.priority, f, item);
  if (why.length) put('impact', { type: 'whys', items: why });
  const intel = intelBlock(f);
  if (intel) {
    const rows = [];
    for (const c of intel.cvss) rows.push(['intel_cvss', c.text + ' ' + c.vector]);
    if (intel.epss) rows.push(['intel_epss', { key: 'intel_epss_value', vars: { score: intel.epss.score, percentile: intel.epss.percentile } }]);
    rows.push(['intel_kev', intel.kev ? { key: 'intel_kev_listed', vars: { day: intel.kev.due || '-' } } : { key: 'intel_kev_no', vars: {} }]);
    put('impact', { type: 'rows', rows });
    if (intel.summary) put('impact', { type: 'text', text: cutText(intel.summary, 1200) });
  }
  if (kind) put('impact', { type: 'key', key: 'td_impact_' + kind.replace('-', '_'), general: true });

  // how to fix: the general text of the weakness first, the tool's own fix and rule link below it
  if (cwe) put('fix', { type: 'key', key: 'td_fix_cwe_' + cwe, general: true });
  else if (kind === 'sast' && cweCategory(f, group)) put('fix', { type: 'key', key: 'td_fix_cat_' + cweCategory(f, group), general: true });
  else if (sc) {
    put('fix', { type: 'key', key: 'td_sc_' + sc + '_fix', general: true });
    if (sc.startsWith('guarddog') && inTestPath((f.location || {}).file)) put('fix', { type: 'key', key: 'td_sc_guarddog_test_note', general: true });
  }
  // the report's own one-line fix ("review the flagged file") only repeats a rule-specific text
  if (!sc && group && group.fix && group.fix.text) put('fix', { type: 'text', text: group.fix.text });
  const fixedVersion = (f.location || {}).fixed_version || (item && item.fix_version) || null;
  const hasPackage = !!(f.location || {}).package;
  if (hasPackage && fixedVersion && !(group && group.fix && String(group.fix.text).includes(String(fixedVersion)))) {
    put('fix', { type: 'key', key: 'td_fix_upgrade', vars: { package: f.location.package, installed: f.location.installed_version || f.location.version || '?', fixed: fixedVersion } });
  }
  if (hasPackage && !fixedVersion && (f.kind === 'sca' || f.kind === 'image')) {
    put('fix', { type: 'key', key: 'td_fix_nofix', general: true });
  }
  if (item && item.major_bump && fixedVersion) put('fix', { type: 'key', key: 'td_pkg_major' });
  if (tool && typeof tool.solution === 'string' && tool.solution) put('fix', { type: 'text', text: tool.solution, fromTool: true });

  // how to prevent: the weakness's own text when there is one, else the kind's general text
  if (cwe) put('prevent', { type: 'key', key: 'td_prevent_cwe_' + cwe, general: true });
  else if (kind === 'sast' && cweCategory(f, group)) put('prevent', { type: 'key', key: 'td_prevent_cat_' + cweCategory(f, group), general: true });
  else if (sc) put('prevent', { type: 'key', key: 'td_sc_' + sc + '_prevent', general: true });
  else if (kind) put('prevent', { type: 'key', key: 'td_prevent_' + kind.replace('-', '_'), general: true });

  // packages
  const pkg = packageFacts(f, item);
  if (pkg) put('packages', { type: 'package', rows: pkg.rows, installed: pkg.installed, fixed: pkg.fixed, lines: pkg.lines });

  // references
  const rows = referenceList(f, group);
  const toolUrls = tool && Array.isArray(tool.references) ? tool.references : [];
  const { links, urls } = distinctLinks(intel ? intel.links : [], toolUrls);
  if (rows.length || urls.length || links.length) put('references', { type: 'refs', rows, links, urls });

  return SECTION_ORDER.filter((id) => out[id] && out[id].length).map((id) => ({ id, items: out[id] }));
}

// The short summary of the drawer: the first teaching items of "happened", the fix line and the
// priority reasons. { happened: items, fix: items, why: items } (any may be empty).
export function drawerSummary(ctx) {
  const sections = teachingSections(ctx);
  const get = (id) => (sections.find((s) => s.id === id) || { items: [] }).items;
  const fix = get('fix').filter((i) => i.type === 'text' || i.type === 'key').slice(0, 2);
  const why = get('impact').filter((i) => i.type === 'whys');
  return { happened: get('happened').slice(0, 2), fix, why };
}

// The state of the preview drawer and the assistant, as plain data so Node can prove the rules
// (finding-details criteria 1, 5, 6). `ask` closes the drawer and opens the assistant; `full`
// flips between the 560 px summary and the full width; `esc` and `close` close the drawer, and a
// closed drawer is left alone so the next Esc belongs to the layer below it.
export function previewStart() {
  return { open: true, wide: false, assistant: false };
}

export function previewStep(state, action) {
  if (!state.open) return state;
  switch (action) {
    case 'ask': return { open: false, wide: false, assistant: true };
    case 'full': return { ...state, wide: !state.wide };
    case 'esc':
    case 'close': return { ...state, open: false, wide: false };
    default: return state;
  }
}
