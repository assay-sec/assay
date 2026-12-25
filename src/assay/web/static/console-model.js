// The rules of the bottom console and of the Investigate page (enterprise-ui S4). Pure functions:
// Node proves them (tests/js/console_c.test.mjs).

export const CONSOLE_KEY = 'assay.ui.console';
export const CONSOLE_TABS = ['assistant', 'logs'];
export const CONSOLE_MAX_LINES = 500;
const ID = /\b[0-9a-f]{16}\b/g;

// The saved state is { open, tab }; anything else becomes the default (collapsed, assistant).
export function parseConsole(raw) {
  const base = { open: false, tab: 'assistant' };
  if (typeof raw !== 'string') return base;
  try {
    const v = JSON.parse(raw);
    return {
      open: v && v.open === true,
      tab: v && CONSOLE_TABS.includes(v.tab) ? v.tab : 'assistant',
    };
  } catch {
    return base;
  }
}

export function serializeConsole(state) {
  return JSON.stringify({ open: state.open === true, tab: CONSOLE_TABS.includes(state.tab) ? state.tab : 'assistant' });
}

// Ctrl+` (Control and the backtick) toggles the console.
export function isConsoleKey(ev) {
  return ev.ctrlKey === true && !ev.metaKey && !ev.altKey && (ev.key === '`' || ev.code === 'Backquote');
}

// The finding ids that an answer names, in order, once each, and only those the run has.
export function citedIds(text, knownIds) {
  const known = knownIds instanceof Set ? knownIds : new Set(knownIds || []);
  const out = [];
  for (const id of String(text || '').match(ID) || []) {
    if (known.has(id) && !out.includes(id)) out.push(id);
  }
  return out;
}

// The source chips of an answer: [{ id, title }] for the findings it cites, `rows` are the table rows.
export function sourceChips(text, rows) {
  const byId = new Map((rows || []).map((r) => [r.id, r]));
  return citedIds(text, byId.keys()).map((id) => ({ id, title: byId.get(id).title }));
}

// The findings of the right column: the ones named in the conversation, plus the ones of the context
// chips, without repeats, at most `limit`.
export function citedFindings(texts, chipIds, rows, limit = 20) {
  const byId = new Map((rows || []).map((r) => [r.id, r]));
  const order = [];
  for (const id of chipIds || []) if (byId.has(id) && !order.includes(id)) order.push(id);
  for (const text of texts || []) for (const id of citedIds(text, byId.keys())) if (!order.includes(id)) order.push(id);
  return order.slice(0, limit).map((id) => byId.get(id));
}

// The kept lines of the console after one more: a new array with the last `max` entries.
export function keepLines(kept, entry, max = CONSOLE_MAX_LINES) {
  const next = (kept || []).concat([entry]);
  return next.length > max ? next.slice(next.length - max) : next;
}
