// Hash routes and the load states of a view (web-redesign S1, door 3). Only `location.hash` is
// used, so the server keeps serving just `/`. Pure functions (no DOM): Node proves them
// (tests/js/router.test.mjs); the controller in dashboard.js inserts every text with textContent.

export const VIEWS = [
  'overview', 'findings', 'sast', 'secrets', 'sca', 'fixes', 'attack', 'supply-chain', 'agent-config', 'containers', 'dast', 'runs', 'history',
  'logs', 'live', 'alerts', 'hunt', 'investigate', 'finding',
];
export const DEFAULT_VIEW = 'overview';
export const SORTS = ['severity', 'title', 'location', 'tool', 'state'];
export const DIRS = ['asc', 'desc'];
export const CHANGES = ['new', 'severity'];
export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
export const STATES = ['confirmed', 'needs_validation', 'rejected'];
export const KINDS = ['sca', 'secret', 'sast', 'iac', 'image', 'dast', 'supply-chain', 'agent-config', 'license'];
const FREE = ['run', 'tool', 'q', 'source', 'task', 'technique', 'tactic']; // free text values, bounded

// Parameters with a closed list of values; a value outside the list is dropped.
const CLOSED = {
  sev: SEVERITIES, state: STATES, status: ['open', 'fixed', 'unverified', 'rejected'], kind: KINDS, sort: SORTS, dir: DIRS, change: CHANGES, rejected: ['1'], noise: ['1'],
  stream: ['stdout', 'stderr', 'event'], level: ['debug', 'info', 'warn', 'error'],
};
const MAX_FREE = 200;

function decode(text) {
  try {
    return decodeURIComponent(text.replace(/\+/g, ' '));
  } catch (e) {
    return '';
  }
}

// '#/sast?run=r1&sev=high' -> { view: 'sast', id: null, params: { run: 'r1', sev: 'high' } }.
// An unknown view is the Overview; `sev`, `state`, `kind` and `tool` may hold several values
// separated by commas (OR inside a group).
export function parseHash(hash) {
  const raw = String(hash || '').replace(/^#\/?/, '');
  const cut = raw.indexOf('?');
  const path = (cut < 0 ? raw : raw.slice(0, cut)).split('/').filter(Boolean);
  const query = cut < 0 ? '' : raw.slice(cut + 1);
  let view = DEFAULT_VIEW;
  let id = null;
  if (path.length && VIEWS.includes(path[0])) {
    view = path[0];
    if (view === 'alerts' && path[1] === 'wall') id = 'wall'; // the NOC wall (S7)
    if (view === 'finding') {
      id = path[1] ? decode(path[1]).slice(0, MAX_FREE) : null;
      if (!id) view = DEFAULT_VIEW;
    }
  }
  const params = {};
  for (const pair of query.split('&')) {
    if (!pair) continue;
    const eq = pair.indexOf('=');
    const name = decode(eq < 0 ? pair : pair.slice(0, eq));
    const value = decode(eq < 0 ? '' : pair.slice(eq + 1));
    if (FREE.includes(name)) {
      if (value) params[name] = value.slice(0, MAX_FREE);
      continue;
    }
    if (Object.prototype.hasOwnProperty.call(CLOSED, name)) {
      const allowed = value.split(',').filter((v) => CLOSED[name].includes(v));
      const multi = ['sev', 'state', 'kind', 'stream'].includes(name);
      if (allowed.length) params[name] = multi ? allowed.join(',') : allowed[0];
    }
  }
  return { view, id, params };
}

// The inverse of parseHash; values go through encodeURIComponent.
export function buildHash(view, id, params) {
  let hash = '#/' + (VIEWS.includes(view) ? view : DEFAULT_VIEW);
  if ((view === 'finding' || (view === 'alerts' && id === 'wall')) && id) hash += '/' + encodeURIComponent(id);
  const parts = [];
  const order = ['run', 'sev', 'state', 'status', 'kind', 'tool', 'q', 'sort', 'dir', 'rejected', 'noise', 'change', 'source', 'stream', 'level', 'task', 'technique', 'tactic'];
  for (const name of order) {
    const value = params && params[name];
    if (value !== undefined && value !== null && String(value) !== '') {
      parts.push(name + '=' + encodeURIComponent(String(value)));
    }
  }
  return parts.length ? hash + '?' + parts.join('&') : hash;
}

// Which run a route opens (criterion 13). `runs` is newest first.
export function resolveRun(runs, wanted) {
  if (!runs || runs.length === 0) return { state: 'empty', run: null };
  if (!wanted) return { state: 'ok', run: runs[0] };
  const found = runs.find((r) => r.id === wanted);
  return found ? { state: 'ok', run: found } : { state: 'missing', run: null };
}

// Runs `load()` and reports its phases through `hooks` (criterion 14): `skeleton()` only when the
// call takes longer than `delay` ms, then one of `ready(data)`, `expired()` (HTTP 401) or
// `failed(error)` (5xx, a network failure, anything else). Returns the data, or null.
export async function loadPhase(load, hooks, delay = 150, timers = { set: (f, ms) => setTimeout(f, ms), clear: (id) => clearTimeout(id) }) {
  let shown = false;
  const timer = timers.set(() => {
    shown = true;
    hooks.skeleton();
  }, delay);
  try {
    const data = await load();
    timers.clear(timer);
    hooks.ready(data, shown);
    return data;
  } catch (error) {
    timers.clear(timer);
    if (error && error.status === 401) hooks.expired(error, shown);
    else hooks.failed(error, shown);
    return null;
  }
}
