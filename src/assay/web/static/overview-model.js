// Pure rules of the Overview (web-redesign S2). No DOM access: Node proves them
// (tests/js/overview.test.mjs). The view puts every text into the page with textContent.

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
export const KIND_NAMES = ['sast', 'secret', 'sca', 'supply-chain', 'image', 'iac', 'dast', 'agent-config', 'license'];

// The change against the previous run (criterion 22): "+3", "-2" or "0"; null for the first run.
export function deltaText(delta) {
  if (delta === null || delta === undefined) return null;
  if (delta > 0) return '+' + delta;
  if (delta < 0) return '-' + Math.abs(delta);
  return '0';
}

// 'up' (more findings), 'down' (fewer) or 'same': the direction drawn as an arrow beside the sign.
export function deltaDirection(delta) {
  if (!delta) return 'same';
  return delta > 0 ? 'up' : 'down';
}

// The text of the limit of the gate (criterion 23): "high" or the missing field.
export function failOnText(failOn) {
  return failOn ? String(failOn) : null;
}

// Kinds whose tools all ended `skipped` or `failed`, in the order of KIND_NAMES; each with the
// entries that explain why.
export function uncoveredKinds(coverage) {
  const out = [];
  for (const kind of KIND_NAMES) {
    const entries = (coverage || []).filter((c) => c.kind === kind);
    if (entries.length && entries.every((c) => c.status !== 'ran')) out.push({ kind, entries });
  }
  return out;
}

// "+N more" count of a change list shown with at most `shown` items.
export function moreCount(total, shown) {
  return Math.max(0, total - shown);
}

// The sign colour class of a delta: more findings is bad, fewer is good, no change is neutral.
export function deltaTone(delta) {
  if (!delta) return 'neutral';
  return delta > 0 ? 'worse' : 'better';
}

// ---- the direction-C layout (enterprise-ui S1) -------------------------------------------------

// Findings at or above the gate's limit, from the counts of the run: "high" counts critical + high.
// null when the limit is not recorded or is not a severity.
export function atOrAbove(counts, failOn) {
  const at = SEVERITIES.indexOf(String(failOn || ''));
  if (at < 0) return null;
  return SEVERITIES.slice(0, at + 1).reduce((sum, sev) => sum + ((counts && counts[sev]) || 0), 0);
}

// One line per tool (a tool that covers two kinds is one line): its kinds, its status (`ran` when
// any of its entries ran, else `failed` when any failed, else `skipped`) and how many findings of
// `rows` name it. `counts` is `{ tool: n }` (see toolFindingCounts).
export function coverageRows(coverage, counts) {
  const byTool = new Map();
  for (const c of coverage || []) {
    if (!byTool.has(c.tool)) byTool.set(c.tool, { tool: c.tool, kinds: [], statuses: [], reason: null });
    const row = byTool.get(c.tool);
    if (!row.kinds.includes(c.kind)) row.kinds.push(c.kind);
    row.statuses.push(c.status);
    if (c.reason && !row.reason && c.status !== 'ran') row.reason = c.reason;
  }
  return Array.from(byTool.values()).map((row) => ({
    tool: row.tool,
    kinds: row.kinds,
    status: row.statuses.includes('ran') ? 'ran' : row.statuses.includes('failed') ? 'failed' : 'skipped',
    reason: row.reason,
    findings: (counts && counts[row.tool]) || 0,
  }));
}

// "7/7": the tools that ran of the tools the run lists.
export function toolsSummary(coverage) {
  const rows = coverageRows(coverage, null);
  return { ran: rows.filter((r) => r.status === 'ran').length, total: rows.length };
}

// Findings per tool name, from the flat rows of the report (a finding found by two tools counts for both).
export function toolFindingCounts(rows) {
  const counts = {};
  for (const row of rows || []) for (const tool of row.tools || []) counts[tool] = (counts[tool] || 0) + 1;
  return counts;
}

// Findings a hunter found and the replay reproduced; `rows` carry `replayed` (see table-model.js).
export function reproducedCount(rows) {
  return (rows || []).filter((r) => (r.tools || []).includes('hunter') && r.replayed === true).length;
}

// The last `limit` runs of /api/trends as bars: id, "MM-DD" label, the counts per severity, the total.
export function trendBars(runs, limit = 10) {
  // a run that never finished and recorded nothing (gate "incomplete", no findings) is not a bar
  const real = (runs || []).filter((r) => !(r.gate === 'incomplete' && !r.total));
  return real.slice(-limit).map((r) => {
    const counts = {};
    let total = 0;
    for (const sev of SEVERITIES) {
      counts[sev] = (r.counts && r.counts[sev]) || 0;
      total += counts[sev];
    }
    const m = /^\d{4}-(\d{2}-\d{2})/.exec(String(r.date || r.id || ''));
    return { id: r.id, label: m ? m[1] : String(r.id), counts, total };
  });
}

// The tactics of the ATT&CK matrix with the distinct findings each holds, in the matrix order.
export function tacticStrip(matrix) {
  const out = [];
  for (const tactic of (matrix && matrix.tactics) || []) {
    const ids = new Set();
    for (const tech of tactic.techniques || []) for (const id of tech.finding_ids || []) ids.add(String(id));
    out.push({ tactic: String(tactic.tactic), count: ids.size });
  }
  return out;
}

// The top findings of the overview with the tools and the state the report rows know; at most `limit`.
export function topWithRows(top, rows, limit = 8) {
  const byId = new Map((rows || []).map((r) => [r.id, r]));
  return (top || []).slice(0, limit).map((f) => {
    const row = byId.get(f.id);
    return { ...f, tools: row ? row.tools : [], state: row ? row.state : null };
  });
}

// Upgrades worth doing first: the ones with a fixed version, as the route ranks them, at most `limit`.
export function fixFirst(items, limit = 5) {
  return (items || []).filter((i) => i.fix_version !== null && i.fix_version !== undefined).slice(0, limit);
}

// The names the dashboard shows for the tool ids a run lists; an id not here is shown as it is.
export const TOOL_NAMES = {
  trivy: 'Trivy', gitleaks: 'Gitleaks', trufflehog: 'TruffleHog', semgrep: 'Semgrep', opengrep: 'Opengrep',
  codeql: 'CodeQL', zizmor: 'zizmor', checkov: 'Checkov', 'kube-linter': 'kube-linter', zap: 'OWASP ZAP',
  nuclei: 'Nuclei', sqlmap: 'sqlmap', dalfox: 'dalfox', params: 'Params', osv: 'OSV',
  hunter: 'AI Hunter', licenses: 'Licenses', 'supply-chain': 'Supply chain', 'agent-config': 'Agent config',
  controls: 'Controls',
};

export function toolName(id) {
  return Object.prototype.hasOwnProperty.call(TOOL_NAMES, id) ? TOOL_NAMES[id] : String(id);
}

// The tools line of the finding drawer: the display names of the row's tool ids, or an em dash.
export function toolsLine(row) {
  const tools = ((row || {}).tools || []).map(toolName);
  return tools.join(', ') || '\u2014';
}

// The coverage lines the card shows: those that ran with the most findings first, then the rest as
// they came; at most `limit` unless `all`. Returns { shown, hidden } (hidden is a count).
export function coverageWindow(lines, limit, all) {
  const rank = { ran: 0, failed: 1, skipped: 2 };
  const sorted = (lines || []).map((l, i) => [l, i]).sort((a, b) => (rank[a[0].status] ?? 3) - (rank[b[0].status] ?? 3)
    || b[0].findings - a[0].findings || a[1] - b[1]).map((x) => x[0]);
  if (all || sorted.length <= limit) return { shown: sorted, hidden: 0 };
  return { shown: sorted.slice(0, limit), hidden: sorted.length - limit };
}
