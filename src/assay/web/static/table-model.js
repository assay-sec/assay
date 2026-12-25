// Pure rules of the findings table (web-redesign S3): rows from the report data, `filterFindings`,
// `sortFindings`, `windowRows`, the active row and the palette search of findings. No DOM access;
// the table code puts every cell into the page with textContent only.
export const ROW_HEIGHT = 36;
export const CARD_HEIGHT = 72; // a finding as a two-line card (390 px windows)
export const WINDOW_SPARE = 10;
export const MAX_ROW_ELEMENTS = 60;
export const VIRTUAL_FROM = 100; // a list longer than this is virtualized
export const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info'];
export const STATE_ORDER = ['confirmed', 'needs_validation', 'rejected'];
export const PALETTE_LIMIT = 8;
export const MIN_ID_PREFIX = 4;

// The ten columns, left to right, and the container widths below which columns drop (table.css has
// the same numbers in its @container rules): [max width in px, columns hidden at or under it].
export const COLUMNS = ['check', 'severity', 'title', 'kind', 'location', 'tool', 'cwe', 'attack', 'state', 'seen'];
export const COLUMN_DROPS = [[999, ['seen', 'cwe']], [859, ['attack', 'kind']], [699, ['tool']]];

// The columns shown in a table container `width` px wide, in order.
export function visibleColumns(width) {
  const hidden = new Set();
  for (const [max, cols] of COLUMN_DROPS) if (width <= max) for (const c of cols) hidden.add(c);
  return COLUMNS.filter((c) => !hidden.has(c));
}

const RANK = Object.fromEntries(SEVERITY_ORDER.map((s, i) => [s, i]));
const STATE_RANK = Object.fromEntries(STATE_ORDER.map((s, i) => [s, i]));

// Every finding of the report data as a flat row: { id, severity, state, title, where, kind, tools,
// tool, ruleId, note }.
// A finding whose proof of concept was replayed: the grounding says so, or the noise signal does.
function isReplayed(o) {
  if (o.grounding && o.grounding.replay && o.grounding.replay.replayed) return true;
  return ((o.noise && o.noise.signals) || []).some((s) => s.code === 'poc_replayed');
}

export function rowsFromReport(data) {
  const rows = [];
  for (const g of (data && data.groups) || []) {
    for (const o of g.occurrences.concat(g.extra || [])) {
      rows.push({
        id: o.id, severity: o.severity, state: o.state, title: o.title, where: o.where || '',
        kind: g.kind, cwe: g.cwe || [], tools: o.tools || [], tool: (o.tools || []).join(', '), ruleId: g.rule_id || '',
        replayed: isReplayed(o),
        note: o.note || null, suppression: o.suppression || null, noise: o.noise || null,
      });
    }
  }
  return rows;
}

// A finding grouped as likely noise (false-positive-reduction S3): never one with a floor and never
// a critical one, whatever the block says, so a bad block cannot hide the worst findings.
export function isCollapsed(row) {
  const n = row.noise;
  return !!n && n.hint === 'likely_noise' && !n.floor && row.severity !== 'critical';
}

// The signal codes of the collapsed rows with their counts, most frequent first.
export function noiseCodes(rows) {
  const counts = {};
  for (const r of rows) {
    for (const s of (r.noise && r.noise.signals) || []) {
      if (s.effect === 'noise') counts[s.code] = (counts[s.code] || 0) + 1;
    }
  }
  return Object.entries(counts).sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1));
}

// The reasons of a row as one line, in the language the server sent them in.
export function reasonLine(row) {
  return ((row.noise && row.noise.signals) || [])
    .filter((s) => s.effect === 'noise')
    .map((s) => s.text || s.reason)
    .join('; ');
}

function listOf(value) {
  if (Array.isArray(value)) return value;
  return value ? String(value).split(',').filter(Boolean) : [];
}

// filters: { sev, state, kind, tool (arrays or comma text), q, rejected (true shows `rejected`),
// ids (a Set: only these findings) }. AND between groups, OR inside a group; the search matches
// title, location, rule id, id and tool without regard to case. `rejected` findings stay out
// unless `rejected` is true.
export function filterFindings(rows, filters = {}) {
  const sev = listOf(filters.sev);
  const state = listOf(filters.state);
  const kind = listOf(filters.kind);
  const tool = listOf(filters.tool);
  const needle = String(filters.q || '').trim().toLowerCase();
  return rows.filter((r) => {
    if (r.state === 'rejected' && !filters.rejected && !state.includes('rejected')) return false;
    if (sev.length && !sev.includes(r.severity)) return false;
    if (state.length && !state.includes(r.state)) return false;
    if (kind.length && !kind.includes(r.kind)) return false;
    if (tool.length && !r.tools.some((x) => tool.includes(x))) return false;
    if (filters.ids && !filters.ids.has(r.id)) return false;
    if (needle) {
      const hay = [r.title, r.where, r.ruleId, r.id, r.tool].join('\n').toLowerCase();
      if (!hay.includes(needle)) return false;
    }
    return true;
  });
}

function text(a, b) {
  const x = String(a).toLowerCase();
  const y = String(b).toLowerCase();
  return x < y ? -1 : x > y ? 1 : 0;
}

function byId(a, b) {
  return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
}

function bySeverity(a, b) {
  return (RANK[a.severity] ?? 9) - (RANK[b.severity] ?? 9);
}

// Sort by 'severity' (critical first), 'title', 'location', 'tool' or 'state'; `dir` is 'asc' or
// 'desc'. The sort is stable: ties go by severity, title and id, so the same input always gives
// the same order. Returns a new array.
export function sortFindings(rows, sort = 'severity', dir = 'asc') {
  const sign = dir === 'desc' ? -1 : 1;
  const primary = {
    severity: bySeverity,
    title: (a, b) => text(a.title, b.title),
    location: (a, b) => text(a.where, b.where),
    tool: (a, b) => text(a.tool, b.tool),
    state: (a, b) => (STATE_RANK[a.state] ?? 9) - (STATE_RANK[b.state] ?? 9),
  }[sort] || bySeverity;
  return rows.slice().sort((a, b) => sign * primary(a, b) || bySeverity(a, b) || text(a.title, b.title) || byId(a, b));
}

// The rows to put into the page: windowRows({ total, scrollTop, viewport, rowHeight }) ->
// { start, end, before, after } where `before` and `after` are the heights (px) of the space the
// rows left out would take. A list of 100 rows or fewer is shown whole; a longer one renders the
// visible rows plus WINDOW_SPARE rows each side, never more than MAX_ROW_ELEMENTS.
export function windowRows({ total, scrollTop = 0, viewport = 600, rowHeight = ROW_HEIGHT }) {
  if (total <= VIRTUAL_FROM) return { start: 0, end: total, before: 0, after: 0 };
  const first = Math.floor(Math.max(0, scrollTop) / rowHeight);
  const visible = Math.ceil(viewport / rowHeight) + 1;
  let start = Math.max(0, first - WINDOW_SPARE);
  let end = Math.min(total, first + visible + WINDOW_SPARE);
  if (end - start > MAX_ROW_ELEMENTS) end = start + MAX_ROW_ELEMENTS;
  if (end > total) {
    end = total;
    start = Math.max(0, end - MAX_ROW_ELEMENTS);
  }
  return { start, end, before: start * rowHeight, after: (total - end) * rowHeight };
}

// The new active index for j (next) and k (prev): stays in 0..count-1, none -> the first row.
export function moveActive(index, count, action) {
  if (count <= 0) return -1;
  if (index < 0) return 0;
  if (action === 'next') return Math.min(count - 1, index + 1);
  if (action === 'prev') return Math.max(0, index - 1);
  return index;
}

// The scrollTop that brings row `index` into a viewport of `viewport` px (header excluded), or the
// current one when it is already visible.
export function scrollFor(index, scrollTop, viewport, rowHeight = ROW_HEIGHT) {
  const top = index * rowHeight;
  if (top < scrollTop) return top;
  if (top + rowHeight > scrollTop + viewport) return top + rowHeight - viewport;
  return scrollTop;
}

// The ids of the findings a `change=` filter keeps: `new` (entered) or `severity` (changed), from
// the diff of the open run against the previous one.
export function changeIds(diff, change) {
  const list = change === 'new' ? diff.entered : change === 'severity' ? diff.changed : [];
  return new Set((list || []).map((f) => f.id));
}

// The counts of a row list per severity, kind and tool, for the pills.
export function countBy(rows, field) {
  const out = {};
  for (const r of rows) {
    const keys = field === 'tool' ? r.tools : [r[field]];
    for (const k of keys) out[k] = (out[k] || 0) + 1;
  }
  return out;
}

// "123 of 1,765" numbers.
// A location as [directory, name]: the name (file, with its line) is what tells rows apart, so it is
// shown whole and the directory gives way first. No `/` (a package, a URL ending in `/`): all name.
export function splitLocation(where) {
  const text = String(where || '');
  const at = text.lastIndexOf('/', text.length - 2);
  return at < 0 ? ['', text] : [text.slice(0, at + 1), text.slice(at + 1)];
}

export function formatCount(n) {
  return Number(n).toLocaleString('en-US');
}

// The palette's findings (criterion 49): up to 8 non-rejected findings whose title, location or
// rule id hold every term, or whose id starts with a query of 4 or more characters.
export function findingMatches(rows, query, limit = PALETTE_LIMIT) {
  const q = String(query || '').trim().toLowerCase();
  if (!q) return [];
  const terms = q.split(/\s+/);
  const out = [];
  for (const r of rows) {
    if (r.state === 'rejected') continue;
    const hay = [r.title, r.where, r.ruleId].join('\n').toLowerCase();
    const byText = terms.every((term) => hay.includes(term));
    const byId = q.length >= MIN_ID_PREFIX && r.id.toLowerCase().startsWith(q);
    if (byText || byId) out.push(r);
    if (out.length === limit) break;
  }
  return out;
}
