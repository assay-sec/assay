// Layout rules of the dashboard (web-ux S1, door 1). It builds no HTML and touches no node (the page
// inserts text with textContent only). Pure functions and no DOM access, so Node
// proves them (tests/js/layout.test.mjs). The widths reach the page only through
// `element.style.setProperty` (CSSOM), never through a `style` attribute, which the CSP
// `style-src 'self'` blocks.

export const DEFAULTS = { runs: 280, chat: 380 };
export const MINIMUMS = { runs: 200, center: 360, chat: 300 };
export const MAXIMUMS = { runs: 700, chat: 800 };
export const HANDLE = 6;
export const STEP = 16;
export const BREAKPOINT = 1100;
export const STORAGE_KEY = 'assay.ui.layout';
export const MAX_CHIPS = 5;
export const TOO_MANY = 'no máximo 5 itens de contexto';

function whole(value, fallback) {
  if (typeof value !== 'number' && typeof value !== 'string') return fallback;
  if (typeof value === 'string' && value.trim() === '') return fallback;
  const n = Number(value);
  return Number.isFinite(n) ? Math.round(n) : fallback;
}

// The widest `which` ('runs' or 'chat') may be: its own maximum, and what is left of the window
// once `other` (the other side column), the two handles and the centre minimum are taken out. The
// minimum of the column wins when the window is too narrow for the three minimums.
export function maxWidth(which, other, viewport) {
  const room = viewport - other - 2 * HANDLE - MINIMUMS.center;
  return Math.max(MINIMUMS[which], Math.min(MAXIMUMS[which], room));
}

// The width of `which` once the minimums and the maximums hold. `other` is the width of the other
// side column and `viewport` the window width.
export function clampWidth(which, value, other, viewport) {
  const wanted = whole(value, DEFAULTS[which]);
  return Math.max(MINIMUMS[which], Math.min(wanted, maxWidth(which, other, viewport)));
}

// Both widths fitted to the window (a width saved on a large monitor, a window made smaller). In
// drawer mode the chat is not in the flow, so the runs column only shares the window with the
// centre minimum; the chat then only has its own bounds and the window width.
export function fitLayout(runs, chat, viewport) {
  const finite = Number.isFinite(Number(viewport)) && Number(viewport) > 0;
  const wide = finite ? Number(viewport) : Infinity;
  const drawer = finite && isDrawer(wide);
  const ownRuns = clampWidth('runs', runs, 0, Infinity);
  const ownChat = clampWidth('chat', chat, 0, Infinity);
  if (drawer) {
    return {
      runs: clampWidth('runs', ownRuns, 0, wide),
      chat: Math.max(MINIMUMS.chat, Math.min(ownChat, wide)),
    };
  }
  const fittedChat = clampWidth('chat', ownChat, ownRuns, wide);
  return { runs: clampWidth('runs', ownRuns, fittedChat, wide), chat: fittedChat };
}

// Arrow keys move the handle: on the runs handle right widens the runs column, on the chat handle
// right narrows the chat column (the handle moves right, the chat gets smaller).
export function keyDelta(which, key) {
  const dir = key === 'ArrowRight' ? 1 : key === 'ArrowLeft' ? -1 : 0;
  return which === 'runs' ? dir * STEP : -dir * STEP;
}

// The widths after a pointer drag: `x` is the pointer position in the window.
export function dragWidth(which, x, viewport) {
  return which === 'runs' ? Math.round(x) : Math.round(viewport - x);
}

export function loadLayout(storage, viewport) {
  const layout = { runs: DEFAULTS.runs, chat: DEFAULTS.chat, collapsed: false, theme: '' };
  try {
    const raw = storage && storage.getItem(STORAGE_KEY);
    if (!raw) return layout;
    const saved = JSON.parse(raw);
    if (saved && typeof saved === 'object') {
      const fit = fitLayout(
        whole(saved.runs, DEFAULTS.runs), whole(saved.chat, DEFAULTS.chat), viewport,
      );
      layout.runs = fit.runs;
      layout.chat = fit.chat;
      layout.collapsed = saved.collapsed === true;
      layout.theme = saved.theme === 'dark' || saved.theme === 'light' ? saved.theme : '';
    }
  } catch (e) {
    return { runs: DEFAULTS.runs, chat: DEFAULTS.chat, collapsed: false, theme: '' };
  }
  return layout;
}

export function saveLayout(storage, layout) {
  try {
    storage.setItem(STORAGE_KEY, JSON.stringify(layout));
    return true;
  } catch (e) {
    return false;
  }
}

// Below 1100 px the chat is a drawer; 1100 px and above it is a fixed column.
export function isDrawer(viewport) {
  return viewport < BREAKPOINT;
}

// Light is the default whatever the system prefers (enterprise-ui, AD-500 supersedes AD-096); only
// a saved `dark` changes it. `prefersDark` is kept for old callers and ignored.
export function resolveTheme(saved, prefersDark) {
  return saved === 'dark' ? 'dark' : 'light';
}

export function nextTheme(saved, prefersDark) {
  return resolveTheme(saved, prefersDark) === 'light' ? 'dark' : 'light';
}

// Context chips (criterion 7): at most 5, the same item twice is one chip.
export function addChip(chips, chip) {
  if (chips.some((c) => c.kind === chip.kind && c.id === chip.id)) return { chips, error: null };
  if (chips.length >= MAX_CHIPS) return { chips, error: TOO_MANY };
  return { chips: [...chips, chip], error: null };
}

// The chips that stay when the user goes to another page: a chip the user attached from one place
// (the preview drawer) belongs to that place, so it does not stack with the next finding's chip.
// An entry is { chip, fromPage, hash }; the finding page already detaches its own.
export function keepOnNavigate(entries, hash) {
  return entries.filter((e) => e.fromPage || e.hash === hash);
}

export function removeChip(chips, chip) {
  return chips.filter((c) => !(c.kind === chip.kind && c.id === chip.id));
}
