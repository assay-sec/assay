// Pure rules of the findings list in the direction-C layout (enterprise-ui S2): the ATT&CK index of
// the matrix, the first-seen dates of the history, the CSV export and the selection of the bulk
// bar. No DOM access: Node proves them (tests/js/findings_c.test.mjs).

export const MAX_BULK_ASK = 5; // the assistant takes at most 5 context chips (layout.js MAX_CHIPS)

// The matrix of `GET /api/runs/{run}/attack` as lookups: per finding its technique and tactic ids,
// per tactic the ids of its findings.
export function tacticIndex(matrix) {
  const byFinding = new Map();
  const tacticIds = {};
  for (const tactic of (matrix && matrix.tactics) || []) {
    const name = String(tactic.tactic);
    tacticIds[name] = tacticIds[name] || new Set();
    for (const tech of tactic.techniques || []) {
      for (const raw of tech.finding_ids || []) {
        const id = String(raw);
        tacticIds[name].add(id);
        if (!byFinding.has(id)) byFinding.set(id, { techniques: [], tactics: [] });
        const entry = byFinding.get(id);
        if (!entry.techniques.includes(tech.id)) entry.techniques.push(tech.id);
        if (!entry.tactics.includes(name)) entry.tactics.push(name);
      }
    }
  }
  const counts = {};
  for (const name of Object.keys(tacticIds)) counts[name] = tacticIds[name].size;
  return { byFinding, tacticIds, counts };
}

// "YYYY-MM-DD" of the run a finding was first seen in, by finding id (also its last id), from
// `GET /api/history`. A finding the history does not know is not in the map.
export function firstSeenIndex(history) {
  const dates = new Map();
  for (const run of (history && history.runs) || []) {
    dates.set(run.id, String(run.date || run.id).slice(0, 10));
  }
  const out = new Map();
  for (const f of (history && history.findings) || []) {
    const date = dates.get(f.first_seen);
    if (!date) continue;
    out.set(f.id, date);
    if (f.last_id) out.set(f.last_id, date);
  }
  return out;
}

// The rows with `attack` (technique ids), `tactics` and `firstSeen` (or null) filled in. Returns
// the same row objects, changed in place.
export function attachExtras(rows, { index, firstSeen }) {
  for (const r of rows) {
    const hit = index ? index.byFinding.get(r.id) : null;
    r.attack = hit ? hit.techniques : [];
    r.tactics = hit ? hit.tactics : [];
    r.firstSeen = (firstSeen && firstSeen.get(r.id)) || null;
  }
  return rows;
}

// The ids a tactic filter keeps (a Set), or null when no tactic is chosen. Several tactics are OR.
export function tacticFilterIds(index, tactics) {
  const names = Array.isArray(tactics) ? tactics : String(tactics || '').split(',').filter(Boolean);
  if (!names.length || !index) return null;
  const ids = new Set();
  for (const name of names) for (const id of index.tacticIds[name] || []) ids.add(id);
  return ids;
}

// The intersection of the id sets that are not null; null when all are null.
export function intersectIds(...sets) {
  const live = sets.filter((s) => s instanceof Set);
  if (!live.length) return null;
  return new Set(Array.from(live[0]).filter((id) => live.every((s) => s.has(id))));
}

// The text of a CWE or ATT&CK cell: the first entry, "+N" for more, "—" for none.
export function firstPlusMore(list) {
  const items = Array.isArray(list) ? list : [];
  if (!items.length) return '—';
  return items.length > 1 ? items[0] + ' +' + (items.length - 1) : items[0];
}

const CSV_COLUMNS = ['id', 'severity', 'state', 'kind', 'title', 'location', 'tools', 'cwe', 'attack', 'first_seen'];

function csvCell(value) {
  let text = String(value === null || value === undefined ? '' : value);
  if (/^[=+\-@\t\r]/.test(text)) text = "'" + text; // a spreadsheet must not run a finding's title
  return /[",\n\r]/.test(text) ? '"' + text.replace(/"/g, '""') + '"' : text;
}

// The rows as CSV text (header first, one line per row, "\n" line ends).
export function toCsv(rows) {
  const lines = [CSV_COLUMNS.join(',')];
  for (const r of rows) {
    lines.push([
      r.id, r.severity, r.state, r.kind, r.title, r.where, (r.tools || []).join(' '),
      (r.cwe || []).join(' '), (r.attack || []).join(' '), r.firstSeen || '',
    ].map(csvCell).join(','));
  }
  return lines.join('\n') + '\n';
}

// A new Set with `id` added or removed.
export function toggleId(selected, id) {
  const next = new Set(selected);
  if (next.has(id)) next.delete(id);
  else next.add(id);
  return next;
}

// All of `ids` when some are not selected yet, none when all are (the header checkbox).
export function toggleAll(selected, ids) {
  const all = ids.length > 0 && ids.every((id) => selected.has(id));
  const next = new Set(selected);
  for (const id of ids) {
    if (all) next.delete(id);
    else next.add(id);
  }
  return next;
}

// The selected ids that are among `rows`, in the order of `rows` (a filter can hide a checked row).
export function selectedRows(rows, selected) {
  return rows.filter((r) => selected.has(r.id));
}
