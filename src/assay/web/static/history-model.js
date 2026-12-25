// The pure rules of the History view (findings-history): what the runs table and the findings
// table show, and how the status filter counts. No DOM; Node proves them (tests/js/history.test.mjs).
// The numbers come from `GET /api/history`; this file only arranges them, it never drops a finding.

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
export const STATUSES = ['open', 'fixed', 'unverified', 'rejected'];

// The runs newest first (the API sends them oldest first).
export function runsNewestFirst(runs) {
  return (runs || []).slice().reverse();
}

// The delta of a run as the cells of the table, or null for the first run of the window.
export function deltaCells(run) {
  const d = run && run.delta;
  if (!d) return null;
  return { new: d.new, fixed: d.fixed, persistent: d.persistent, unverified: d.unverified };
}

// How many finding rows the table draws before "Show all": the data is never cut, only the DOM.
export const ROW_CAP = 200;

// "_one" keys say the singular: the notes are plain strings, so the key carries the plural.
function counted(key, n) {
  return n === 1 ? key + '_one' : key;
}

// The notes the view must say out loud: older runs cut, partial runs and unreadable ones left out,
// and findings a run could not read (they must never look fixed in silence).
export function historyNotes(history) {
  const notes = [];
  const runs = history.runs || [];
  if (history.truncated) notes.push({ key: counted('hist_trunc', runs.length), n: runs.length });
  if (history.skipped_scoped > 0) {
    notes.push({ key: counted('hist_scoped', history.skipped_scoped), n: history.skipped_scoped });
  }
  if (history.unreadable > 0) {
    notes.push({ key: counted('hist_unreadable', history.unreadable), n: history.unreadable });
  }
  for (const r of runs) {
    if (r.skipped_findings > 0) {
      notes.push({ key: counted('hist_skipped', r.skipped_findings), n: r.skipped_findings, run: r.date || r.id });
    }
  }
  return notes;
}

// The rows the table draws: all of them, or the first ROW_CAP when there are more and the user has
// not asked for every one.
export function visibleRows(findings, all) {
  return all || findings.length <= ROW_CAP ? findings : findings.slice(0, ROW_CAP);
}

// ---- the findings table (S3) ------------------------------------------------------------------

// How many findings each status pill covers; `all` always counts every finding, whatever is chosen.
export function statusCounts(findings) {
  const counts = { all: 0, open: 0, fixed: 0, unverified: 0, rejected: 0 };
  for (const f of findings || []) {
    counts.all += 1;
    if (Object.prototype.hasOwnProperty.call(counts, f.status)) counts[f.status] += 1;
  }
  return counts;
}

// The findings the pill shows, in the order the server sent; an unknown or empty status is `all`.
export function filterFindings(findings, status) {
  const list = findings || [];
  return STATUSES.includes(status) ? list.filter((f) => f.status === status) : list;
}

// The badges of a row, by i18n key suffix: nothing a finding carries is left unsaid.
export function badgesOf(f) {
  const out = [];
  if (f.suppression) out.push(f.suppression.state === 'expired' ? 'expired' : 'suppressed');
  if (f.noise === 'likely_noise') out.push('noise');
  if (f.status === 'rejected') out.push('rejected');
  if (f.reappeared) out.push('reappeared');
  if (f.before_window) out.push('before');
  return out;
}

// "1101" -> [true, true, false, true]
export function presenceCells(presence) {
  return String(presence || '').split('').map((c) => c === '1');
}
