// Pure rules of the log viewer (live-logs S2, criteria 20-26, 31, 37): filtering, search, the
// virtualized window, merging batches by cursor without repeating a line, ordering by time and the
// jump to the next error. No DOM access, so Node proves them (tests/js/logs.test.mjs); the view
// puts every text into the page with textContent only.

export const ROW_H = 20; // px, a log row has a fixed height unless lines wrap
export const MARGIN = 20; // rows rendered above and below the visible ones
export const MAX_ROWS = 200; // never more rows than this in the DOM
export const PAGE = 1000; // lines per page of a source
export const COPY_MAX = 5000;
export const LEVELS = ['debug', 'info', 'warn', 'error'];
export const STREAMS = ['stdout', 'stderr', 'event'];
export const MAX_HITS = 20; // highlighted pieces per line

const LEVEL_RANK = { debug: 0, info: 1, warn: 2, error: 3 };

// "2026-11-20T14:03:22.123Z" -> "14:03:22.123"; a record without a stamp shows dashes.
export function clock(ts) {
  const m = /T(\d{2}:\d{2}:\d{2})(?:\.(\d{1,3}))?/.exec(String(ts || ''));
  return m ? m[1] + '.' + (m[2] || '').padEnd(3, '0') : '--:--:--.---';
}

// The text marker that goes with the colour of stderr and error lines.
export function marker(rec) {
  if (rec.level === 'error') return 'ERR';
  if (rec.level === 'warn') return 'WARN';
  if (rec.stream === 'stderr') return 'stderr';
  return '';
}

export function rowClass(rec) {
  const parts = ['log-row'];
  if (rec.level === 'error') parts.push('lvl-error');
  else if (rec.level === 'warn') parts.push('lvl-warn');
  else if (rec.level === 'debug') parts.push('lvl-debug');
  if (rec.stream === 'stderr') parts.push('stream-stderr');
  if (rec.stream === 'event') parts.push('stream-event');
  if (rec.kind) parts.push('kind-' + String(rec.kind).replace(/[^a-z_]/g, ''));
  return parts.join(' ');
}

// The filter of the hash (#/logs?...&q=timeout&stream=stderr&level=warn) -> { q, streams, level }.
export function filterFromParams(params) {
  const p = params || {};
  const streams = String(p.stream || '').split(',').filter((s) => STREAMS.includes(s));
  const level = LEVELS.includes(p.level) ? p.level : '';
  return { q: String(p.q || ''), streams, level };
}

export function paramsFromFilter(filter) {
  const out = {};
  if (filter.q) out.q = filter.q;
  if (filter.streams && filter.streams.length) out.stream = filter.streams.join(',');
  if (filter.level) out.level = filter.level;
  return out;
}

// True when the filter keeps the record: AND between the groups (text, stream, level), OR inside
// the stream group; the level is a floor ("from warn up"); the text is a case-insensitive substring.
export function matches(rec, filter, needle) {
  if (filter.source && rec.source !== filter.source) return false;
  if (filter.streams && filter.streams.length && !filter.streams.includes(rec.stream)) return false;
  if (filter.level && (LEVEL_RANK[rec.level] ?? 1) < LEVEL_RANK[filter.level]) return false;
  if (needle && String(rec.line).toLowerCase().indexOf(needle) < 0) return false;
  return true;
}

// The positions of `lines` the filter keeps, in order (indexes, not copies: 100 000 lines stay cheap).
export function filterIndexes(lines, filter) {
  const needle = String((filter && filter.q) || '').toLowerCase();
  const out = [];
  for (let i = 0; i < lines.length; i += 1) {
    if (matches(lines[i], filter || {}, needle)) out.push(i);
  }
  return out;
}

// The pieces of `text` with the search hits marked: [{ text, hit }]. An empty needle is one piece.
export function highlightParts(text, q) {
  const s = String(text);
  const needle = String(q || '').toLowerCase();
  if (!needle) return [{ text: s, hit: false }];
  const lower = s.toLowerCase();
  const parts = [];
  let at = 0;
  let hits = 0;
  while (hits < MAX_HITS) {
    const found = lower.indexOf(needle, at);
    if (found < 0) break;
    if (found > at) parts.push({ text: s.slice(at, found), hit: false });
    parts.push({ text: s.slice(found, found + needle.length), hit: true });
    at = found + needle.length;
    hits += 1;
  }
  if (at < s.length) parts.push({ text: s.slice(at), hit: false });
  return parts.length ? parts : [{ text: s, hit: false }];
}

// The rows to put into the page for fixed-height rows: the visible ones plus MARGIN each side,
// never more than MAX_ROWS. `before` and `after` are the px of the rows left out.
export function windowLines({ total, scrollTop = 0, viewport = 600, rowHeight = ROW_H }) {
  const first = Math.floor(Math.max(0, scrollTop) / rowHeight);
  const visible = Math.ceil(viewport / rowHeight) + 1;
  let start = Math.max(0, first - MARGIN);
  let end = Math.min(total, first + visible + MARGIN);
  if (end - start > MAX_ROWS) end = start + MAX_ROWS;
  if (end > total) {
    end = total;
    start = Math.max(0, end - MAX_ROWS);
  }
  if (start > end) start = end;
  return { start, end, before: start * rowHeight, after: (total - end) * rowHeight };
}

// How many 20 px lines a text takes when it wraps at `chars` characters per line.
export function wrapLines(text, chars) {
  return Math.max(1, Math.ceil(String(text).length / Math.max(10, chars)));
}

// A line that is one long JSON object or array: worth showing indented (see `prettyJson`).
export const JSON_MIN = 100; // shorter lines read fine as they are
export const JSON_MAX = 20000; // a line cut at 8 000 characters by the writer is never valid JSON
export function looksJson(text) {
  const s = String(text);
  if (s.length < JSON_MIN || s.length > JSON_MAX) return false;
  const first = s.trimStart().charAt(0);
  return first === '{' || first === '[';
}

// The same JSON indented over several lines, or null when the text is not one JSON object or array
// (the viewer then shows the raw line). Masking keeps the structure, so a masked line parses.
export function prettyJson(text) {
  if (!looksJson(text)) return null;
  try {
    const value = JSON.parse(String(text));
    if (value === null || typeof value !== 'object') return null;
    return JSON.stringify(value, null, 2);
  } catch (e) {
    return null;
  }
}

// Cumulative heights (px) of the filtered rows for wrapped lines: prefix[i] is the top of row i. A
// row that was drawn once has its measured height in `measured` (a WeakMap by record); the others
// are estimated from the characters per line. Without `wrapped` only the lines that look like JSON
// (shown indented) can take more than one row.
export function heightPrefix(lines, indexes, chars, measured, rowHeight = ROW_H, extra = 0, wrapped = true) {
  const prefix = new Float64Array(indexes.length + 1);
  for (let i = 0; i < indexes.length; i += 1) {
    const rec = lines[indexes[i]];
    const known = measured ? measured.get(rec) : 0;
    const rows = wrapped || looksJson(rec.line)
      ? wrapLines(String(rec.line) + ' '.repeat(extra), chars) : 1;
    const height = known || rows * rowHeight;
    prefix[i + 1] = prefix[i] + height;
  }
  return prefix;
}

// The window of variable-height rows: the same contract as windowLines, over a prefix array.
export function windowByHeights({ prefix, scrollTop = 0, viewport = 600 }) {
  const total = prefix.length - 1;
  const rowAt = (y) => {
    let lo = 0;
    let hi = total;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if (prefix[mid + 1] > y) hi = mid;
      else lo = mid + 1;
    }
    return lo;
  };
  const first = rowAt(Math.max(0, scrollTop));
  const last = Math.min(total, rowAt(scrollTop + viewport) + 1);
  let start = Math.max(0, first - MARGIN);
  let end = Math.min(total, last + MARGIN);
  if (end - start > MAX_ROWS) end = start + MAX_ROWS;
  return { start, end, before: prefix[start], after: prefix[total] - prefix[end] };
}

function compare(a, b) {
  const at = a.ts || '';
  const bt = b.ts || '';
  if (at !== bt) return at < bt ? -1 : 1;
  if (a.source !== b.source) return a.source < b.source ? -1 : 1;
  return (a.seq || 0) - (b.seq || 0);
}

// ---- the store: lines of one or many sources, sorted by (ts, source, seq), each line once -----------

export function newStore() {
  return { lines: [], next: {}, last: {} };
}

// Adds a page or a stream batch `{ source, from, next, lines }`; returns how many lines were new.
// A batch that ends at or before the cursor is a repeat; one that overlaps it keeps only the
// lines with a newer `seq`, so a reconnect never shows a line twice nor loses one.
export function mergeBatch(store, batch) {
  const source = batch.source;
  const cursor = store.next[source] || 0;
  if (batch.next <= cursor && batch.lines.length) return 0;
  const seen = store.last[source] || 0;
  const overlaps = batch.from < cursor;
  let added = 0;
  for (const rec of batch.lines) {
    if (overlaps && rec.seq > 0 && rec.seq <= seen) continue;
    insertSorted(store.lines, rec);
    if (rec.seq > (store.last[source] || 0)) store.last[source] = rec.seq;
    added += 1;
  }
  if (batch.next > cursor) store.next[source] = batch.next;
  return added;
}

function insertSorted(lines, rec) {
  const n = lines.length;
  if (n === 0 || compare(lines[n - 1], rec) <= 0) {
    lines.push(rec);
    return;
  }
  let lo = 0;
  let hi = n;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (compare(lines[mid], rec) <= 0) lo = mid + 1;
    else hi = mid;
  }
  lines.splice(lo, 0, rec);
}

// Forget one source (a `reset`: its file was recreated).
export function resetSource(store, source) {
  store.lines = store.lines.filter((r) => r.source !== source);
  delete store.next[source];
  delete store.last[source];
}

// The cursors to reopen a stream with: "semgrep:1234,gitleaks:0".
export function cursorParam(store, sources) {
  return sources.map((s) => s + ':' + (store.next[s] || 0)).join(',');
}

// ---- jump to the next error ----------------------------------------------------------------------------

// The position (in `indexes`) of the next error after `from` (-1 for none yet), wrapping to the
// first after the last; -1 when there is no error at all.
export function nextError(lines, indexes, from) {
  const n = indexes.length;
  for (let step = 1; step <= n; step += 1) {
    const pos = (from + step + n) % n;
    if (lines[indexes[pos]].level === 'error') return pos;
  }
  return -1;
}

export function hasError(lines, indexes) {
  return nextError(lines, indexes, -1) >= 0;
}

// ---- the list of sources -----------------------------------------------------------------------------

// The source to open: the wanted one when it exists, else the first with an error, else the first.
export function pickSource(sources, wanted) {
  if (!sources || !sources.length) return null;
  const named = sources.find((s) => s.source === wanted);
  if (named) return named.source;
  const failed = sources.find((s) => s.status === 'failed');
  return (failed || sources[0]).source;
}

// "1.2 s", "3 m 04 s", "1 h 02 m"; empty when a stamp is missing.
export function duration(started, ended) {
  const a = Date.parse(started || '');
  const b = Date.parse(ended || '');
  if (!Number.isFinite(a) || !Number.isFinite(b) || b < a) return '';
  const ms = b - a;
  if (ms < 60000) return (ms / 1000).toFixed(1) + ' s';
  const s = Math.floor(ms / 1000);
  if (s < 3600) return Math.floor(s / 60) + ' m ' + String(s % 60).padStart(2, '0') + ' s';
  return Math.floor(s / 3600) + ' h ' + String(Math.floor((s % 3600) / 60)).padStart(2, '0') + ' m';
}

export function formatBytes(n) {
  const v = Number(n) || 0;
  if (v < 1024) return v + ' B';
  if (v < 1048576) return (v / 1024).toFixed(1) + ' KB';
  return (v / 1048576).toFixed(1) + ' MB';
}

// ---- copy ----------------------------------------------------------------------------------------------

// The text of the filtered lines to copy: at most COPY_MAX, `cut` is true when more were left out.
export function copyText(lines, indexes, withSource) {
  const take = indexes.slice(0, COPY_MAX);
  const rows = take.map((i) => {
    const r = lines[i];
    return clock(r.ts) + ' ' + (withSource ? r.source + ' ' : '') + r.line;
  });
  return { text: rows.join('\n'), cut: indexes.length > COPY_MAX, count: take.length };
}

// "loaded 3 000 of 120 000" while a source loads: the byte size over the average line is not known,
// so the total is the line count of the source list.
export function groupDigits(n) {
  return String(Number(n) || 0).replace(/\B(?=(\d{3})+(?!\d))/g, ' ');
}
