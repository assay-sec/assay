// The search of the command palette (web-redesign S1, criteria 15 and 16). Pure functions, no DOM:
// Node proves them (tests/js/palette.test.mjs). The dialog in palette.js puts every label into the
// page with textContent only.

export const MAX_PER_GROUP = 8;
export const MAX_RUNS = 5;

// Every space separated term must appear in the label (case-insensitive, any order). Items whose
// label starts with the first term come first; the order of the input breaks the other ties.
// An empty query keeps every item. At most `limit` items.
export function searchPalette(items, query, limit = MAX_PER_GROUP) {
  const terms = String(query || '').toLowerCase().split(/\s+/).filter(Boolean);
  if (terms.length === 0) return items.slice(0, limit);
  const scored = [];
  items.forEach((item, index) => {
    const text = String(item.search || item.label).toLowerCase();
    if (!terms.every((term) => text.includes(term))) return;
    const first = String(item.label).toLowerCase().startsWith(terms[0]) ? 0 : 1;
    scored.push({ item, first, index });
  });
  scored.sort((a, b) => a.first - b.first || a.index - b.index);
  return scored.slice(0, limit).map((s) => s.item);
}

// The groups the dialog shows for `query`. `actions` and `runs` (newest first) are
// `[{ id, label, search? }]`; `findings` is optional: a list, or a function of the query returning the items. With an empty query the
// Actions are all shown and Runs holds the 5 newest; a group with no match is left out.
export function buildGroups({ query, actions, runs, findings, asks }, titles) {
  const empty = !String(query || '').trim();
  const groups = [];
  if (titles.ask && asks) {
    // enterprise-ui: the Ask Assay group comes first; a typed query is itself offered as a question
    const found = empty ? asks : searchPalette(asks, query);
    const items = empty ? found : [{ id: 'ask:free', label: String(query).trim(), text: String(query).trim(), icon: 'sparkle' }, ...found];
    if (items.length) groups.push({ id: 'ask', title: titles.ask, items });
  }
  const acts = empty ? actions : searchPalette(actions, query);
  if (titles.goto) {
    const go = acts.filter((a) => String(a.id).startsWith('go:'));
    const rest = acts.filter((a) => !String(a.id).startsWith('go:'));
    if (go.length) groups.push({ id: 'actions', title: titles.goto, items: go });
    if (rest.length) groups.push({ id: 'actions', title: titles.actions, items: rest });
  } else if (acts.length) groups.push({ id: 'actions', title: titles.actions, items: acts });
  const rs = searchPalette(runs, query, MAX_RUNS);
  if (rs.length) groups.push({ id: 'runs', title: titles.runs, items: rs });
  if (!empty && findings) {
    // a function answers for the query itself (the table's own matching, criterion 49)
    const fs = typeof findings === 'function' ? findings(query) : searchPalette(findings, query);
    if (fs.length) groups.push({ id: 'findings', title: titles.findings, items: fs });
  }
  return groups;
}

// The flat list the arrow keys walk.
export function flatten(groups) {
  const flat = [];
  for (const group of groups) for (const item of group.items) flat.push({ group: group.id, item });
  return flat;
}

// ArrowDown and ArrowUp stay inside the list (they do not wrap).
export function moveSelection(index, count, key) {
  if (count <= 0) return -1;
  if (key === 'ArrowDown') return Math.min(count - 1, index + 1);
  if (key === 'ArrowUp') return Math.max(0, index - 1);
  return Math.max(0, Math.min(count - 1, index));
}
