// Saved filters of a tab (web-redesign S3, criterion 45): at most 10 per tab, a name of up to 40
// characters, kept in `assay.ui.filters.<tab>`. No DOM access; every storage call is in try/catch and
// a failing storage leaves the list working for the session only. The names go into the page with
// textContent only.
export const MAX_SAVED = 10;
export const MAX_NAME = 40;
export const FILTERS_KEY = 'assay.ui.filters.';
const PARAMS = ['sev', 'state', 'kind', 'tool', 'tactic', 'q', 'sort', 'dir', 'rejected'];

const session = new Map(); // tab -> list, used when the storage fails

export function pick(params) {
  const out = {};
  for (const name of PARAMS) if (params && params[name]) out[name] = String(params[name]);
  return out;
}

export function loadFilters(storage, tab) {
  try {
    const raw = JSON.parse(storage.getItem(FILTERS_KEY + tab) || 'null');
    if (Array.isArray(raw)) {
      return raw.filter((f) => f && typeof f.name === 'string' && f.params).slice(0, MAX_SAVED);
    }
  } catch (e) {
    return session.get(tab) || [];
  }
  return session.get(tab) || [];
}

export function writeFilters(storage, tab, list) {
  session.set(tab, list);
  try {
    storage.setItem(FILTERS_KEY + tab, JSON.stringify(list));
    return true;
  } catch (e) {
    return false;
  }
}

// Adds (or replaces, by name) a filter. -> { ok, list, error: 'name' | 'limit' | undefined }.
export function addFilter(list, name, params) {
  const clean = String(name || '').trim().slice(0, MAX_NAME);
  if (!clean) return { ok: false, list, error: 'name' };
  const at = list.findIndex((f) => f.name === clean);
  if (at < 0 && list.length >= MAX_SAVED) return { ok: false, list, error: 'limit' };
  const next = list.slice();
  const entry = { name: clean, params: pick(params) };
  if (at < 0) next.push(entry);
  else next[at] = entry;
  return { ok: true, list: next };
}

export function removeFilter(list, name) {
  return list.filter((f) => f.name !== name);
}
