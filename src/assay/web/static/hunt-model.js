// Pure rules of the Hunt view (hunt-view, AD-418 to AD-423): the labels and numbers the header and
// the task list show, the collapse of long outputs, and the paging of a timeline. No DOM access, so
// Node proves them (tests/js/hunt.test.mjs). Every string here is untrusted content: the view puts
// it in with textContent only. The box command lines of `logs/hunter.jsonl` are read by the server
// (`hunt_view.parse_command`, the same format `parseCommand` of `hunter-model.js` reads), so this
// file receives commands, exit codes and durations already split.

export const COLLAPSE_LINES = 20; // lines of an output shown before "show all"
export const PAGE = 200; // events asked per page
export const REFRESH_MS = 3000; // while the run is `running`
export const STATUSES = ['planned', 'running', 'ended', 'interrupted', 'not_reached'];
export const RUN_STATUSES = ['finished', 'running', 'interrupted'];

export function runStatus(value) {
  return RUN_STATUSES.includes(value) ? value : 'interrupted';
}

export function taskStatus(value) {
  return STATUSES.includes(value) ? value : 'ended';
}

// "12 of 200" or "12" when the cap is unknown; "unknown" is the caller's text for a missing value.
export function usage(used, cap, unknown) {
  if (used === null || used === undefined) return unknown;
  if (cap === null || cap === undefined) return String(used);
  return used + ' / ' + cap;
}

export function costLabel(cost, unknown) {
  if (cost === null || cost === undefined || typeof cost !== 'number') return unknown;
  return '$' + cost.toFixed(cost < 1 ? 4 : 2);
}

// The newest run that has a hunt: the server sends them newest first.
export function defaultRun(runs, wanted) {
  const ids = (runs || []).map((r) => r.id);
  if (wanted && ids.includes(wanted)) return wanted;
  return ids.length ? ids[0] : null;
}

// Counts per status in a fixed order, zero ones kept (the numbers at the top of the list).
export function countRows(counts) {
  return STATUSES.map((s) => ({ status: s, n: Number((counts || {})[s] || 0) }));
}

// The task to open: the one named, else the one running, else the first that has started.
export function defaultTask(tasks, wanted) {
  const list = tasks || [];
  if (wanted && list.some((t) => t.id === wanted)) return wanted;
  const live = list.find((t) => t.status === 'running') || list.find((t) => t.status === 'interrupted');
  if (live) return live.id;
  const done = list.find((t) => t.status === 'ended');
  return done ? done.id : list.length ? list[0].id : null;
}

export function filterTasks(tasks, status) {
  return status ? (tasks || []).filter((t) => t.status === status) : tasks || [];
}

// An output cut after COLLAPSE_LINES lines: { head, hidden, total }; `hidden` 0 means no button.
export function collapse(text, limit = COLLAPSE_LINES) {
  const lines = String(text || '').split('\n');
  if (lines.length <= limit) return { head: lines.join('\n'), hidden: 0, total: lines.length };
  return { head: lines.slice(0, limit).join('\n'), hidden: lines.length - limit, total: lines.length };
}

// The path of one page of a timeline; ids come from the server's own lists, but are encoded anyway.
export function timelinePath(run, task, from) {
  return '/api/runs/' + encodeURIComponent(run) + '/hunt/tasks/' + encodeURIComponent(task)
    + '/timeline?from=' + (from || 0) + '&limit=' + PAGE;
}

// Pages merged: a page starting where the last ended is appended; a page of an older cursor
// replaces what it covers (the refresh reads again from the start of the last page).
export function mergePage(events, page) {
  const base = (events || []).slice(0, page.from);
  return base.concat(page.events || []);
}

// What a painted timeline shows: the task, the events and whether more pages remain. Two equal keys
// mean a refresh brought nothing new, so the view keeps the DOM (and what the reader opened).
export function timelineKey(task, events, last) {
  return JSON.stringify([task, last ? last.total : null, last ? last.next : null, events || []]);
}

export function shouldRefresh(status, hidden) {
  return status === 'running' && !hidden;
}

// Seconds as "1.2 s" or "3 min 4 s".
export function durationLabel(seconds) {
  if (seconds === null || seconds === undefined) return '';
  if (seconds < 60) return seconds.toFixed(seconds < 10 ? 2 : 1) + ' s';
  const total = Math.round(seconds);
  return Math.floor(total / 60) + ' min ' + (total % 60) + ' s';
}
