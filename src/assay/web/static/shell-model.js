// Pure rules of the shell (web-redesign S1): theme, navigation, the run picker rows and the
// keyboard shortcuts. No DOM access, so Node proves them (tests/js/shell.test.mjs). The page puts
// every string it gets from here into the document with textContent only.

import { t } from './i18n.js';

export const THEME_KEY = 'assay.ui.theme';
export const NAV_KEY = 'assay.ui.nav';
export const RAIL_FROM = 1100; // 1100 to 1279 px: a 56 px rail of icons
export const FULL_FROM = 1280; // 1280 px and up: the 220 px navigation
export const GO_TIMEOUT = 1500; // ms the `g` key waits for its second key

// The navigation, in order, in three groups (enterprise-ui criterion 4). `kinds` are the finding
// kinds a tab shows (the badge sums them); `group` is the heading the item sits under.
export const NAV_GROUPS = [
  { id: 'posture', label: 'nav_group_posture' },
  { id: 'sources', label: 'nav_group_sources' },
  { id: 'operations', label: 'nav_group_operations' },
];

export const NAV_ITEMS = [
  { id: 'overview', group: 'posture', icon: 'overview', label: 'nav_overview', kinds: null },
  { id: 'findings', group: 'posture', icon: 'findings', label: 'nav_findings', kinds: null, total: true },
  { id: 'attack', group: 'posture', icon: 'shield', label: 'nav_attack', kinds: null },
  { id: 'investigate', group: 'posture', icon: 'sparkle', label: 'nav_investigate', kinds: null },
  { id: 'sast', group: 'sources', icon: 'code', label: 'nav_sast', kinds: ['sast'] },
  { id: 'secrets', group: 'sources', icon: 'key', label: 'nav_secrets', kinds: ['secret'] },
  { id: 'sca', group: 'sources', icon: 'package', label: 'nav_sca', kinds: ['sca'] },
  { id: 'fixes', group: 'sources', icon: 'upload', label: 'nav_fixes', kinds: null },
  { id: 'supply-chain', group: 'sources', icon: 'link', label: 'nav_supply', kinds: ['supply-chain', 'license'] },
  { id: 'agent-config', group: 'sources', icon: 'sparkle', label: 'nav_agent', kinds: ['agent-config'] },
  { id: 'containers', group: 'sources', icon: 'container', label: 'nav_containers', kinds: ['image', 'iac'] },
  { id: 'dast', group: 'sources', icon: 'globe', label: 'nav_dast', kinds: ['dast'] },
  { id: 'hunt', group: 'sources', icon: 'crosshair', label: 'nav_hunt', kinds: null },
  { id: 'runs', group: 'operations', icon: 'runs', label: 'nav_runs', kinds: null },
  { id: 'history', group: 'operations', icon: 'history', label: 'nav_history', kinds: null },
  { id: 'live', group: 'operations', icon: 'activity', label: 'nav_live', kinds: null },
  { id: 'logs', group: 'operations', icon: 'terminal', label: 'nav_logs', kinds: null },
  { id: 'alerts', group: 'operations', icon: 'bell', label: 'nav_alerts', kinds: null },
];

// The items of one group, in order.
export function itemsOf(group) {
  return NAV_ITEMS.filter((i) => i.group === group);
}

// `full` (220 px), `rail` (56 px, icons only) or `drawer` (behind the menu button).
export function navMode(width) {
  if (width < RAIL_FROM) return 'drawer';
  if (width < FULL_FROM) return 'rail';
  return 'full';
}

// Light is the default, whatever the system says (AD-500, supersedes AD-096); only a saved `dark`
// changes it.
export function resolveTheme(saved) {
  return saved === 'dark' ? 'dark' : 'light';
}

export function nextTheme(current) {
  return resolveTheme(current) === 'light' ? 'dark' : 'light';
}

export function readTheme(storage) {
  try {
    return resolveTheme(storage && storage.getItem(THEME_KEY));
  } catch (e) {
    return 'light';
  }
}

export function writeTheme(storage, theme) {
  try {
    storage.setItem(THEME_KEY, resolveTheme(theme));
    return true;
  } catch (e) {
    return false;
  }
}

export function loadNav(storage) {
  try {
    const saved = JSON.parse(storage.getItem(NAV_KEY) || 'null');
    return { collapsed: !!(saved && saved.collapsed === true) };
  } catch (e) {
    return { collapsed: false };
  }
}

export function saveNav(storage, nav) {
  try {
    storage.setItem(NAV_KEY, JSON.stringify({ collapsed: nav.collapsed === true }));
    return true;
  } catch (e) {
    return false;
  }
}

// The mode the navigation really has: a collapsed full navigation is the rail.
export function effectiveNavMode(width, nav) {
  const mode = navMode(width);
  return mode === 'full' && nav && nav.collapsed ? 'rail' : mode;
}

export function paletteKeyLabel(platform) {
  return /mac|iphone|ipad/i.test(String(platform || '')) ? '⌘K' : 'Ctrl K';
}

// "2026-11-19T13:54:00Z" -> "2026-11-19 13:54"; anything else is shown as it came.
export function shortDate(value) {
  const m = /^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2})/.exec(String(value || ''));
  return m ? m[1] + ' ' + m[2] : String(value || '');
}

// "2026-11-16 10:20" for a run id of the list (the id itself when the run is not in it).
export function runDateLabel(runs, id) {
  const run = (runs || []).find((r) => r.id === id);
  return run ? shortDate(run.date || run.id) : String(id);
}

export function shortCommit(commit) {
  return commit ? String(commit).slice(0, 7) : '';
}

// The last segment of the repository path.
export function targetName(path) {
  const parts = String(path || '').split(/[\\/]+/).filter(Boolean);
  return parts.length ? parts[parts.length - 1] : '';
}

// The tooltip of the repository name: the whole path, or nothing while the wall hides it.
export function targetTitle(path, hidden) {
  return hidden ? '' : String(path || '');
}

// "<date> · <live_total> findings · gate passed" (criterion 9). The run's own date, or its id.
export function runPickerLabel(run) {
  const live = Number.isFinite(run.live_total) ? run.live_total : run.total || 0;
  return t('picker_row', {
    date: shortDate(run.date || run.id),
    n: live,
    gate: t('gate_' + (run.gate || 'incomplete')),
  });
}

// What a key press means. `state` is `{ pending: 'g' | null, at: ms }` and is changed in place;
// `ev` is `{ key, ctrlKey, metaKey, altKey, field }` with `field` true while the focus is in an
// input, a textarea or a select. Returns an action name or null.
export function newShortcutState() {
  return { pending: null, at: 0 };
}

// What Esc closes, given what is open: the nav (narrow windows), then the assistant drawer, then the
// bottom console. The palette and the dialogs close themselves first (their own capture handler).
// open: { nav, drawer, console } booleans; returns the name to close or null.
export function escapeTarget(open) {
  for (const name of ['nav', 'drawer', 'console']) if (open && open[name]) return name;
  return null;
}

const GO_KEYS = { o: 'go-overview', f: 'go-findings', r: 'go-runs' };

export function handleShortcut(state, ev, now) {
  const key = String(ev.key || '');
  if ((ev.metaKey || ev.ctrlKey) && key.toLowerCase() === 'k') {
    state.pending = null;
    return 'palette';
  }
  if (ev.metaKey || ev.ctrlKey || ev.altKey) return null;
  if (key === 'Escape') {
    state.pending = null;
    return 'escape';
  }
  if (ev.field) return null; // one-key shortcuts never fire while typing
  if (state.pending === 'g') {
    const fresh = now - state.at <= GO_TIMEOUT;
    state.pending = null;
    if (fresh && Object.prototype.hasOwnProperty.call(GO_KEYS, key)) return GO_KEYS[key];
    if (key === 'g') {
      state.pending = 'g';
      state.at = now;
      return null;
    }
  }
  switch (key) {
    case 'g': state.pending = 'g'; state.at = now; return null;
    case '?': return 'help';
    case '/': return 'focus-search';
    case 'j': return 'next';
    case 'k': return 'prev';
    case 'c': return 'toggle-chat';
    case 'Enter': return 'open';
    default: return null;
  }
}

// The lines of the shortcut list: [keys, text key].
export const SHORTCUTS = [
  [['⌘K', 'Ctrl K'], 'help_palette'],
  [['/'], 'help_search'],
  [['j', 'k'], 'help_rows'],
  [['Enter'], 'help_open'],
  [['Esc'], 'help_escape'],
  [['g o', 'g f', 'g r'], 'help_go'],
  [['c'], 'help_chat'],
  [['?'], 'help_help'],
];
