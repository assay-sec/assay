// The pure rules of the NOC wall (alert-panel S7): the overall state and its colour, the reload
// clock, the ranking caps, the tile text, the 60-second highlight of a new malware or KEV alert, the
// ticker and the keys. No DOM access, so Node proves them (tests/js/wall.test.mjs). The ranking is
// the server's (criterion 25): rows come in the order `GET /api/alerts/wall` sent them.

export const RELOAD_MS = 60000;
export const HOT_MS = 60000;
export const STALE_MS = 24 * 3600 * 1000;
export const CAPS = { alerts: 12, feed: 24, ticker: 24, tiles: 48 };
export const PER_GROUP = 4; // the server's cap per feed group; the model holds the same line
export const RELOAD_TIMEOUT_MS = 20000;
export const FUTURE_MS = 5 * 60 * 1000; // an update stamped more than this ahead of the clock is stale
export const LABEL_MAX = 40; // characters shown in a tile; the whole label goes in the title attribute
export const SCAN_COMMAND = 'assay scan .';
export const WALL_COMMAND = 'assay web';
export const WALL_HASH = '#/alerts/wall';
export const GROUPS = ['software', 'servers', 'packages', 'exploited', 'government', 'community'];

// Every colour has a word and a symbol: the state is never colour alone (criterion 58).
export const LEVELS = {
  critical: { key: 'wl_state_critical', symbol: '✖' },
  attention: { key: 'wl_state_attention', symbol: '▲' },
  notice: { key: 'wl_state_notice', symbol: '●' },
  ok: { key: 'wl_state_ok', symbol: '✔' },
  stale: { key: 'wl_state_stale', symbol: '⏱' },
};
const ORDER = ['ok', 'notice', 'attention', 'critical'];

export function levelOf(name) {
  return Object.prototype.hasOwnProperty.call(LEVELS, name) ? name : 'notice';
}

// The server's per-alert rule (criterion 58), kept here for the tests and for a row the server sent
// without a `level`.
export function alertLevel(alert) {
  if (!alert) return 'notice';
  if (alert.type === 'malware' || alert.type === 'kev') return 'critical';
  if (['advisory', 'action', 'eol'].includes(alert.type) && ['high', 'critical'].includes(alert.severity)) return 'attention';
  return 'notice';
}

export function worst(levels) {
  let top = 'ok';
  for (const l of levels) if (ORDER.indexOf(l) > ORDER.indexOf(top)) top = l;
  return top;
}

// The state the status bar shows: STALE replaces the state when the last reload failed, when the
// server says the update is old, or when the local clock says so (a wall left open for hours).
export function status(memory, now) {
  const p = memory && memory.payload;
  if (!p) return memory && memory.failed ? 'stale' : 'ok';
  if (memory.failed || p.stale === true) return 'stale';
  const at = Date.parse(String((p.last_update && p.last_update.at) || ''));
  if (Number.isNaN(at) || now.getTime() - at > STALE_MS || at - now.getTime() > FUTURE_MS) return 'stale';
  return levelOf(p.level);
}

// "12 s", "14 min", "2 h", "3 d" as a text key and number; a clock a little behind shows 0.
export function relative(fromMs, now) {
  if (fromMs === null || fromMs === undefined || Number.isNaN(fromMs)) return { key: 'wl_age_never', values: {} };
  const s = Math.max(0, Math.floor((now.getTime() - fromMs) / 1000));
  if (s < 60) return { key: 'wl_age_seconds', values: { n: s } };
  if (s < 3600) return { key: 'wl_age_minutes', values: { n: Math.floor(s / 60) } };
  if (s < 86400) return { key: 'wl_age_hours', values: { n: Math.floor(s / 3600) } };
  return { key: 'wl_age_days', values: { n: Math.floor(s / 86400) } };
}

export function updateAge(payload, now) {
  const at = Date.parse(String((payload && payload.last_update && payload.last_update.at) || ''));
  return relative(Number.isNaN(at) ? null : at, now);
}

export function clockText(now) {
  const two = (n) => String(n).padStart(2, '0');
  return two(now.getHours()) + ':' + two(now.getMinutes()) + ':' + two(now.getSeconds());
}

export function capped(list, cap, more) {
  const rows = Array.isArray(list) ? list.slice(0, cap) : [];
  const left = Math.max(0, (Array.isArray(list) ? list.length - rows.length : 0) + (Number.isInteger(more) && more > 0 ? more : 0));
  return { rows, more: left };
}

// The five or more counter cards of criterion 57; `tone` says which colour a non-zero card takes.
export function counterCards(payload) {
  const c = (payload && payload.counters) || {};
  const n = (k) => (Number.isInteger(c[k]) ? c[k] : 0);
  return [
    { id: 'new', n: n('new'), tone: n('new') ? 'notice' : 'ok' },
    { id: 'malware', n: n('malware'), tone: n('malware') ? 'critical' : 'ok' },
    { id: 'kev', n: n('kev'), tone: n('kev') ? 'critical' : 'ok' },
    { id: 'epss', n: n('epss'), tone: n('epss') ? 'notice' : 'ok' },
    { id: 'eol', n: n('eol'), tone: n('eol') ? 'attention' : 'ok' },
    { id: 'projects', n: n('projects'), tone: 'info', extra: n('stale_projects') },
    { id: 'sources', n: n('sources_enabled'), tone: n('sources_failed') ? 'attention' : 'info', extra: n('sources_failed') },
  ];
}

// A project tile: the label (or "project N" when labels are hidden), cut for the screen with the
// whole text kept for the title attribute.
export function tileView(tile, showLabels) {
  const full = showLabels !== false && typeof tile.label === 'string' && tile.label ? tile.label : '';
  const chars = Array.from(full);
  return {
    ref: String(tile.ref || ''), n: Number.isInteger(tile.n) ? tile.n : 0, level: levelOf(tile.level),
    text: full ? (chars.length > LABEL_MAX ? chars.slice(0, LABEL_MAX - 1).join('') + '…' : full) : '',
    full, anonymous: !full, open: Number.isInteger(tile.open) ? tile.open : 0, stale: tile.stale === true,
  };
}

// Tiles sorted worst first, then by number, so the red ones are where the eye lands.
export function sortedTiles(tiles) {
  return (Array.isArray(tiles) ? tiles : []).slice().sort((a, b) =>
    ORDER.indexOf(levelOf(b.level)) - ORDER.indexOf(levelOf(a.level)) || (a.n || 0) - (b.n || 0));
}

// "which project" cell of an alert row or a feed item: refs resolved to tile numbers or labels.
export function projectNames(refs, tiles, showLabels) {
  const by = new Map((tiles || []).map((t) => [t.ref, t]));
  return (refs || []).map((r) => by.get(r)).filter(Boolean).map((t) => tileView(t, showLabels));
}

// What an alert row names: the advisory id, or the product and cycle of an end-of-life alert.
export function rowTitle(alert) {
  const pkg = (String(alert.name || '') + ' ' + String(alert.version || '')).trim();
  return { id: String(alert.advisory || ''), pkg };
}

// The ids of the open malware and KEV alerts of a payload.
export function criticalIds(payload) {
  return new Set(((payload && payload.critical) || []).map((c) => c.id));
}

// Criterion 61: the alerts that are in `payload` and were not in the previous one. The first load
// (`previous` null) has nothing "new", so opening the wall never flashes everything.
export function freshCritical(previous, payload) {
  if (!previous) return [];
  return ((payload && payload.critical) || []).filter((c) => !previous.has(c.id));
}

// The highlight book: id -> {until, ref}. `mark` adds the fresh ones for 60 s, `live` drops the
// expired ones and returns the ids and refs still lit.
export function mark(book, fresh, nowMs) {
  const next = new Map(book);
  for (const c of fresh) next.set(c.id, { until: nowMs + HOT_MS, ref: c.ref });
  return next;
}

export function live(book, nowMs) {
  const kept = new Map();
  for (const [id, v] of book) if (v.until > nowMs) kept.set(id, v);
  return { book: kept, ids: new Set(kept.keys()), refs: new Set(Array.from(kept.values(), (v) => v.ref)) };
}

// The feed grouped for the screen: the groups in a fixed order, at most PER_GROUP items each, and for
// every group `more`, the count of what is not on screen (the server's count plus what this cut).
export function feedGroups(payload) {
  const rows = Array.isArray(payload && payload.feed) ? payload.feed : [];
  const left = (payload && payload.feed_more_by_group) || {};
  const known = new Set(GROUPS);
  const out = [];
  for (const g of GROUPS) {
    const items = rows.filter((i) => (known.has(i.group) ? i.group : 'community') === g);
    const server = Number.isInteger(left[g]) && left[g] > 0 ? left[g] : 0;
    if (items.length || server) out.push({ group: g, items: items.slice(0, PER_GROUP), more: Math.max(0, items.length - PER_GROUP) + server });
  }
  return out;
}

// Keep `perGroup` items in each group and, when `dropGroups` is more than 0, drop that many groups
// from the end; whatever is not shown stays in `more` (a group) or in `dropped` (a whole group).
export function trimFeed(groups, perGroup, dropGroups) {
  const kept = groups.slice(0, Math.max(0, groups.length - dropGroups));
  const dropped = groups.slice(kept.length).reduce((n, g) => n + g.items.length + g.more, 0);
  return {
    groups: kept.map((g) => ({ group: g.group, items: g.items.slice(0, perGroup), more: g.more + Math.max(0, g.items.length - perGroup) })),
    dropped,
  };
}

// How many equal blocks fit a box: columns of `tile.w` (with `tile.gap` between) times rows of `tile.h`.
// At least one, so the wall never shows nothing for a small window.
export function fitCount(height, width, tile) {
  if (![height, width, tile && tile.w, tile && tile.h].every((n) => Number.isFinite(n) && n > 0)) return Infinity;
  const gap = Number.isFinite(tile.gap) && tile.gap > 0 ? tile.gap : 0;
  const cols = Math.max(1, Math.floor((width + gap) / (tile.w + gap) + 0.01));
  const rows = Math.max(1, Math.floor((height + gap) / (tile.h + gap) + 0.01));
  return cols * rows;
}

// The headlines of the ticker the feed does not already list (the static ticker of reduced motion).
export function omittedHeadlines(payload) {
  const shown = new Set(((payload && payload.feed) || []).map((i) => i.title));
  return tickerItems(payload).filter((i) => !shown.has(i.title));
}

// The ticker: at most 20 headlines, title and source only (criterion 62).
export function tickerItems(payload) {
  return capped(payload && payload.ticker, CAPS.ticker, 0).rows
    .filter((i) => i && typeof i.title === 'string' && i.title)
    .map((i) => ({ title: i.title, source: String(i.source || '') }));
}

// Empty states: no project registered (scan first), or a quiet wall (everything green).
export function emptyKind(payload) {
  if (!payload) return 'none';
  if (!(payload.counters && payload.counters.projects)) return 'no_projects';
  if (!(payload.alerts && payload.alerts.length)) return 'no_alerts';
  return 'none';
}

export function keyAction(event) {
  if (!event || event.ctrlKey || event.metaKey || event.altKey) return null;
  if (event.key === 'Escape') return 'exit';
  if (event.key === 'f' || event.key === 'F') return 'fullscreen';
  return null;
}

// The sources that are failing, for the health strip.
export function failingSources(payload) {
  return ((payload && payload.sources) || []).filter((s) => s && s.ok !== true).map((s) => String(s.name || s.id));
}
