// Pure rules of the finding page (web-redesign S4). No DOM access: Node proves them
// (tests/js/finding.test.mjs). The page puts every text into the DOM with textContent only.
export const EVIDENCE_MAX = 500;
export const TIMELINE_SCROLL_FROM = 10; // a history of more rows than this scrolls inside its card

// The group of the report data that holds the finding, and the finding's own row in it.
export function findGroup(data, id) {
  for (const group of (data && data.groups) || []) {
    const occ = group.occurrences.concat(group.extra || []).find((o) => o.id === id);
    if (occ) return { group, occ };
  }
  return null;
}

// The evidence as shown: text, cut to 500 characters.
export function evidenceText(evidence) {
  if (typeof evidence !== 'string' || !evidence) return null;
  return evidence.slice(0, EVIDENCE_MAX);
}

// What a dalfox finding proves, in the words the server chose (param-xss, criterion 45): the
// `proof` of the finding's row in the report data, or null for any other finding.
export function proofText(occ) {
  return occ && typeof occ.proof === 'string' && occ.proof ? occ.proof : null;
}

// The advisory evidence block as the page shows it: the status, the confidence and the gap
// codes, or null for a finding with no `grounding` (an older run). Advisory only: nothing here
// feeds a state, a severity or a gate.
export function evidenceBlock(finding) {
  const adv = finding && finding.grounding && finding.grounding.advisory;
  if (!adv || typeof adv !== 'object') return null;
  return {
    status: String(adv.status),
    confidence: String(adv.confidence),
    gaps: Array.isArray(adv.gaps) ? adv.gaps.map(String) : [],
  };
}

// The lines of a code excerpt, numbered; the finding's line (to `end_line` when it has one) is
// marked `hit`. `excerpt` is the body of GET /api/runs/<run>/findings/<id>/code.
export function excerptLines(excerpt, endLine) {
  const last = Number.isInteger(endLine) && endLine >= excerpt.line ? endLine : excerpt.line;
  return excerpt.lines.map((text, i) => {
    const n = excerpt.start_line + i;
    return { n, text, hit: n >= excerpt.line && n <= last };
  });
}

// Whether the finding has a file and a line to show: the code route answers 422 otherwise (DAST, image,
// hunter findings), so the page does not ask. Same rule as the server's `code_excerpt`.
export function wantsCode(finding) {
  const loc = (finding && finding.location) || {};
  return typeof loc.path === 'string' && loc.path !== '' && Number.isInteger(loc.line) && loc.line >= 1;
}

// The facts under the title, as [label key, value] pairs: where it is and, for supply-chain, the
// package, its version, scope and chain. Empty values are left out.
export function factsOf(finding) {
  const loc = finding.location || {};
  const out = [];
  const put = (key, value) => {
    if (value !== undefined && value !== null && value !== '') out.push([key, String(value)]);
  };
  if (finding.kind === 'license') {
    put('fact_package', loc.package);
    put('fact_license', loc.license);
    put('fact_lockfile', loc.path);
    return out;
  }
  if (finding.kind === 'supply-chain') {
    put('fact_package', loc.package);
    put('fact_version', loc.version);
    put('fact_scope', loc.scope);
    if (Array.isArray(loc.chain) && loc.chain.length) put('fact_chain', loc.chain.join(' › '));
    const inner = 'file_line' in loc ? loc.file_line : loc.line;
    put('fact_file', loc.file ? loc.file + (inner ? ':' + inner : '') : null);
    put('fact_lockfile', loc.path);
    return out;
  }
  if (finding.kind === 'sca' || finding.kind === 'image') {
    put('fact_package', loc.package);
    put('fact_version', loc.installed_version);
    put('fact_fixed', loc.fixed_version);
    put('fact_image', loc.image); // an image is an image, not a file
    put('fact_target', finding.kind === 'image' ? loc.target : null);
    put('fact_file', loc.path);
    return out;
  }
  if (finding.kind === 'dast') {
    put('fact_url', ((loc.method || '') + ' ' + (loc.url || '')).trim());
    put('fact_param', loc.param);
    return out;
  }
  put('fact_file', loc.path ? loc.path + (loc.line ? ':' + loc.line : '') : null);
  put('fact_commit', loc.commit ? String(loc.commit).slice(0, 12) : null);
  return out;
}

// The label of an advisory id follows its prefix: CVE- is a CVE, GHSA- a GHSA, any other
// (DLA-, DSA-, OSV ids...) an advisory. Trivy stores any of them under `cve`.
export function referenceKey(id) {
  const text = String(id || '').toUpperCase();
  if (text.startsWith('CVE-')) return 'ref_cve';
  if (text.startsWith('GHSA-')) return 'ref_ghsa';
  return 'ref_advisory';
}

// CVE, CWE and advisory as [label key, value] pairs (always text). Values from the finding and the
// group; one row per distinct value, whatever label it came under (a GHSA id in `cve` and in
// `advisory` is one reference).
export function referenceList(finding, group) {
  const refs = finding.references || {};
  const out = [];
  const seen = new Set();
  const put = (key, value) => {
    if (!value) return;
    const mark = String(value).trim().toUpperCase(); // the same id under two labels is one reference
    if (seen.has(mark)) return;
    seen.add(mark);
    out.push([key, String(value)]);
  };
  if (refs.cve) put(referenceKey(refs.cve), refs.cve);
  for (const cwe of refs.cwe || []) put('ref_cwe', cwe);
  if (group) for (const cwe of group.cwe || []) put('ref_cwe', cwe);
  put('ref_advisory', refs.advisory || (group && group.advisory));
  put('ref_signal', refs.signal);
  return out;
}

// The history as timeline rows. `change` is the text of a severity change against the nearest
// earlier row where the finding existed ("high → medium"), else null. `changedFrom` is the earlier
// severity on its own, so the page can translate both ends (`change` keeps the raw values).
export function timelineRows(history) {
  let previous = null;
  return history.map((row) => {
    let change = null;
    let changedFrom = null;
    if (row.present) {
      if (previous && previous !== row.severity) {
        change = previous + ' → ' + row.severity;
        changedFrom = previous;
      }
      previous = row.severity;
    }
    return Object.assign({}, row, { change, changedFrom });
  });
}

export function longTimeline(history) {
  return history.length > TIMELINE_SCROLL_FROM;
}

// Backspace and Escape go back to the list, but only outside a field and without a dialog.
export function isBackKey(event, inField, dialogOpen) {
  if (inField || dialogOpen) return false;
  if (event.ctrlKey || event.metaKey || event.altKey) return false;
  return event.key === 'Escape' || event.key === 'Backspace';
}

// The hash of the list the page came from: the list view and its params; the plain list otherwise.
export function backTarget(memory) {
  if (memory && memory.view) return { view: memory.view, params: memory.params || {} };
  return { view: 'findings', params: {} };
}

// cve-enrichment S2 (criterion 28): the intel block as the page shows it. The payload carries the
// closed view (assay.intel.view): links are rebuilt from the ids on the server. The page still
// checks each one: only https on the five official hosts becomes an anchor, anything else is text.
export const LINK_HOSTS = ['nvd.nist.gov', 'www.cve.org', 'github.com', 'osv.dev', 'cwe.mitre.org', 'attack.mitre.org'];
// The path every link of a host starts with (assay.intel.links): a host alone is not enough, since
// github.com also serves login and oauth pages.
export const LINK_PATHS = {
  'nvd.nist.gov': '/vuln/detail/',
  'www.cve.org': '/CVERecord',
  'github.com': '/advisories/',
  'osv.dev': '/vulnerability/',
  'cwe.mitre.org': '/data/definitions/',
  'attack.mitre.org': '/techniques/', // attack-map: a technique page, built from a checked id
};
const ADVISORY_PREFIX = /^(CVE|GHSA|MAL|PYSEC|GO|RUSTSEC|OSV|GSD|UVI|DSA|USN|RHSA|ALAS)-/i;
const INTEL_KINDS = ['sca', 'image', 'supply-chain'];

export function isOfficialUrl(url) {
  try {
    const u = new URL(url);
    return (
      u.protocol === 'https:' &&
      LINK_HOSTS.includes(u.hostname) &&
      u.username === '' && u.password === '' && u.port === '' &&
      u.pathname.startsWith(LINK_PATHS[u.hostname])
    );
  } catch (e) {
    return false;
  }
}

// null for a finding with no intel; `empty` true when it holds advisory ids but no intel.
export function intelBlock(finding) {
  const raw = finding && finding.intel;
  if (!raw || typeof raw !== 'object') return null;
  const links = (Array.isArray(raw.links) ? raw.links : []).map((l) => ({
    kind: String(l.kind), id: String(l.id), url: String(l.url), anchor: isOfficialUrl(l.url),
  }));
  const pct = (x) => (typeof x === 'number' ? Math.round(x * 100) : null);
  return {
    status: String(raw.status),
    canonical: String(raw.canonical),
    aliases: (raw.aliases || []).map(String),
    links,
    cvss: (raw.cvss || []).map((c) => ({
      text: (c.score === null || c.score === undefined ? 'n/a' : c.score) + (c.severity ? ' ' + c.severity : ''),
      vector: String(c.vector),
    })),
    kev: raw.kev ? { due: raw.kev.due || null } : null,
    epss: raw.epss ? { score: pct(raw.epss.score), percentile: pct(raw.epss.percentile) } : null,
    fixed: (raw.fixed_in || []).map((f) => String(f.package) + ' ' + (f.versions || []).join(', ')),
    affected: String(raw.affected_check),
    withdrawn: raw.withdrawn === true,
    asOf: raw.as_of || null,
    age: typeof raw.age_days === 'number' && raw.status === 'offline_stale' ? raw.age_days : null,
    sameAs: (raw.same_as || []).map(String),
    cweNames: Object.entries(raw.cwe_names || {}).map(([k, v]) => k + ': ' + v),
    summary: typeof raw.summary === 'string' ? raw.summary : null,
    published: typeof raw.published === 'string' && raw.published ? raw.published : null,
    modified: typeof raw.modified === 'string' && raw.modified ? raw.modified : null,
    sources: (raw.sources || []).map((x) => String(x.name) + (x.fetched ? ' ' + x.fetched : '')),
  };
}

// true for a supply-chain, sca or image finding with an advisory id and no intel block.
export function intelEmpty(finding) {
  if (!finding || finding.intel || !INTEL_KINDS.includes(finding.kind)) return false;
  const refs = finding.references || {};
  return [refs.cve, refs.advisory, finding.rule_id].some((v) => typeof v === 'string' && ADVISORY_PREFIX.test(v));
}

// The links of a reference list, one per distinct URL: the intel links first, then the tool's own
// reference URLs that no earlier link already has. { links: [{ kind, id, url }], urls: [url] }.
export function distinctLinks(intelLinks, toolUrls) {
  const seen = new Set();
  const fresh = (url) => {
    const key = String(url).trim().replace(/\/+$/, '').toLowerCase();
    if (!key || seen.has(key)) return false;
    seen.add(key);
    return true;
  };
  const links = (intelLinks || []).filter((l) => fresh(l.url)).map((l) => ({ kind: l.kind, id: l.id, url: l.url }));
  const urls = (toolUrls || []).map(String).filter(fresh);
  return { links, urls };
}

// What the evidence card says when it has nothing to show: ONE message. `ev` is the evidence route's
// answer or null, `occ` the finding's row in the report data. Returns the i18n keys of the notes the
// card draws about missing evidence: ['evidence_none'] when there is no advisory block, no proof, no
// account and no recorded text; ['ev_none'] when only the advisory block is missing; [] otherwise.
export function evidenceNotes(finding, ev, occ) {
  const hasBlock = !!evidenceBlock(finding);
  const hasContent = !!(proofText(occ) || (ev && ev.proof) || evidenceText(finding.evidence));
  if (!hasBlock && !hasContent) return ['evidence_none'];
  if (!hasBlock) return ['ev_none'];
  return [];
}
