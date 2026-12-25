// Pure rules of the Live view (live-logs S3, criteria 34-45): the reconnection delays, the elapsed
// clock, the status of a source from the stream, the timeline bars and the nav badge. No DOM
// access, so Node proves them (tests/js/live.test.mjs); the view puts the texts into the page with
// textContent only.

export const RECONNECT_MS = [1000, 2000, 4000, 8000, 10000]; // then 10 s for ever
export const BADGE_POLL_MS = 3000;
export const TAIL_LINES = 1000;
export const END_STATES = ['done', 'failed', 'interrupted'];

// The wait before reconnect attempt `n` (0 is the first): 1 s, 2 s, 4 s, 8 s, then 10 s.
export function backoff(n) {
  return RECONNECT_MS[Math.min(Math.max(0, n), RECONNECT_MS.length - 1)];
}

// "1:05", "12:09", "1:02:03" from a start stamp and "now" (ms); empty for an unreadable stamp.
export function elapsed(started, nowMs) {
  const a = Date.parse(started || '');
  if (!Number.isFinite(a)) return '';
  const total = Math.max(0, Math.floor((nowMs - a) / 1000));
  const h = Math.floor(total / 3600);
  const m = Math.floor((total % 3600) / 60);
  const s = total % 60;
  const two = (n) => String(n).padStart(2, '0');
  return h ? h + ':' + two(m) + ':' + two(s) : m + ':' + two(s);
}

export function isEnd(state) {
  return END_STATES.includes(state);
}

// The text key of the end of a run (criterion 40).
export function endKey(state) {
  return 'live_ended_' + (END_STATES.includes(state) ? state : 'failed');
}

// The query of the stream: every source, from the cursor of each one.
export function streamPath(run, cursors) {
  return '/api/runs/' + encodeURIComponent(run) + '/logs/stream?source=all&from=' + cursors;
}

// Keeps the list of sources up to date from what the stream says. Returns the row (new or found).
export function touchSource(sources, name, patch) {
  let row = sources.find((s) => s.source === name);
  if (!row) {
    row = {
      source: name, status: 'running', lines: 0, bytes: 0, started: null, ended: null, rc: null,
      truncated: false,
    };
    sources.push(row);
  }
  Object.assign(row, patch);
  return row;
}

// Counts the lines of a `lines` batch into the row and stretches its time range.
export function countBatch(sources, batch) {
  const last = batch.lines[batch.lines.length - 1];
  const first = batch.lines[0];
  const row = touchSource(sources, batch.source, {});
  row.lines += batch.lines.length;
  if (!row.started && first) row.started = first.ts;
  if (last) row.ended = last.ts;
  return row;
}

// The bars of the timeline: one per source from its first to its last stamp, as x and width in a
// 0..100 box. `now` extends the bars of the sources still running. Sources without a stamp are left out.
export function timelineBars(sources, nowMs) {
  const spans = sources
    .map((s) => ({
      source: s.source,
      status: s.status,
      from: Date.parse(s.started || ''),
      to: s.status === 'running' ? nowMs : Date.parse(s.ended || ''),
    }))
    .filter((s) => Number.isFinite(s.from) && Number.isFinite(s.to));
  if (!spans.length) return [];
  const start = Math.min(...spans.map((s) => s.from));
  const end = Math.max(start + 1000, ...spans.map((s) => s.to));
  const range = end - start;
  return spans.map((s) => {
    const x = ((s.from - start) / range) * 100;
    const width = Math.max(0.8, ((Math.max(s.to, s.from) - s.from) / range) * 100);
    return {
      source: s.source, status: s.status, x: Number(x.toFixed(2)), width: Number(Math.min(width, 100 - x).toFixed(2)),
      failed: s.status === 'failed',
    };
  });
}

// The nav badge: the count and the visible label from the `/api/live` answer.
export function badgeFrom(live) {
  if (!live || live.state !== 'running') return { on: false, n: 0 };
  return { on: true, n: 1 };
}

// A request the server refused because the session is gone (it restarted, or the cookie is not
// the one it issued): reconnecting cannot help, only a reload with the new link can.
export function isExpired(err) {
  return !!err && err.status === 401;
}

// Whether the badge should keep polling: not while the browser tab is hidden.
export function shouldPoll(hidden) {
  return !hidden;
}

// The run id the Live tab should switch to: a scan is running (`/api/live`) and it is not the run
// the tab shows. The tab asks this once its own run has ended.
export function newerRun(live, shownRun) {
  if (!live || live.state !== 'running' || !live.run) return null;
  return live.run === shownRun ? null : live.run;
}

// The params of a click on the Live nav item: a run in progress replaces the run the hash names
// (and its source/search filters, which belong to the old run); with nothing running the tab keeps
// what it showed.
export function liveNavParams(params, live) {
  if (!live || live.state !== 'running' || !live.run) return { ...params };
  return { run: live.run };
}
