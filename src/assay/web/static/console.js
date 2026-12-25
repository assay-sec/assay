// The bottom "Assay console" (enterprise-ui S4, criterion 17): a collapsed bar that Ctrl+` or a click
// expands into a terminal-like panel with an Assistant tab (an `assay>` prompt that sends through the
// same assistant as the drawer, answers with source chips) and a Logs tab (the task output). Its
// state is kept in localStorage. Every text goes in with textContent.
import { add, clear, h } from './dom.js';
import { icon } from './icons.js';
import { t } from './i18n.js';
import { CONSOLE_KEY, CONSOLE_TABS, isConsoleKey, keepLines, parseConsole, serializeConsole, sourceChips } from './console-model.js';

function store() {
  try {
    return window.localStorage;
  } catch {
    return null;
  }
}

// host: { rows() -> table rows of the open run, ask(text) -> bool, openFinding(id), log: the <pre> of
// the task output, openLogs() }.
export function createConsole(host) {
  const saved = store();
  const state = parseConsole(saved ? saved.getItem(CONSOLE_KEY) : null);
  const el = h('section', 'console');
  el.setAttribute('aria-label', t('console_title'));
  const bar = h('button', 'console-bar');
  bar.type = 'button';
  bar.setAttribute('aria-controls', 'console-body');
  const body = h('div', 'console-body');
  body.id = 'console-body';
  const tabs = h('div', 'console-tabs');
  tabs.setAttribute('role', 'tablist');
  const tabButtons = new Map();
  const panes = new Map();
  for (const id of CONSOLE_TABS) {
    const b = h('button', 'console-tab', t('console_tab_' + id));
    b.type = 'button';
    b.setAttribute('role', 'tab');
    b.addEventListener('click', () => {
      state.tab = id;
      paint();
    });
    tabButtons.set(id, b);
    add(tabs, b);
    const pane = h('div', 'console-pane');
    pane.setAttribute('role', 'tabpanel');
    panes.set(id, pane);
  }
  const lines = h('div', 'console-lines');
  lines.setAttribute('role', 'log');
  lines.tabIndex = 0;
  const form = h('div', 'console-prompt');
  const prompt = h('span', 'console-ps1', 'assay>');
  const input = h('input', 'console-input');
  input.type = 'text';
  input.name = 'console-input';
  input.autocomplete = 'off';
  input.placeholder = t('console_placeholder');
  input.setAttribute('aria-label', t('console_placeholder'));
  add(form, prompt, input);
  add(panes.get('assistant'), lines, form);
  const logView = h('pre', 'console-log mono');
  const logActions = h('div', 'console-log-actions');
  const open = h('button', 'console-link', t('console_open_logs'));
  open.type = 'button';
  open.addEventListener('click', () => host.openLogs());
  add(logActions, open);
  add(panes.get('logs'), logView, logActions);
  add(body, tabs, panes.get('assistant'), panes.get('logs'));
  add(el, bar, body);

  function save() {
    const s = store();
    if (s) s.setItem(CONSOLE_KEY, serializeConsole(state));
  }

  function paint() {
    el.classList.toggle('open', state.open);
    body.hidden = !state.open;
    bar.setAttribute('aria-expanded', state.open ? 'true' : 'false');
    clear(bar);
    add(bar, icon('terminal', { size: 14 }), h('span', 'console-bar-title', t('console_title')),
      h('span', 'console-bar-hint', t('console_hint')));
    for (const id of CONSOLE_TABS) {
      const on = state.tab === id;
      tabButtons.get(id).setAttribute('aria-selected', on ? 'true' : 'false');
      panes.get(id).hidden = !on;
    }
    if (state.open && state.tab === 'logs') logView.textContent = host.log.textContent || t('console_no_logs');
    save();
  }

  // The lines are kept as { kind, text, rows } (the last CONSOLE_MAX_LINES); the DOM is built only
  // while the console is open, and all at once when it opens.
  let kept = [];
  let stale = false;

  function drawLine({ kind, text, rows }) {
    const row = h('div', 'console-line console-' + kind);
    add(row, h('span', 'console-ps1', kind === 'you' ? 'assay>' : '→'), h('span', 'console-text', text));
    if (kind === 'answer') {
      const chips = sourceChips(text, rows);
      if (chips.length) {
        const wrap = h('span', 'console-sources');
        add(wrap, h('span', 'console-src-label', t('console_sources')));
        for (const c of chips) {
          const b = h('button', 'src-chip', c.title);
          b.type = 'button';
          b.addEventListener('click', () => host.openFinding(c.id));
          add(wrap, b);
        }
        add(row, wrap);
      }
    }
    add(lines, row);
  }

  function drawAll() {
    clear(lines);
    for (const entry of kept) drawLine(entry);
    stale = false;
    lines.scrollTop = lines.scrollHeight;
  }

  function line(kind, text, rows) {
    const entry = { kind, text, rows };
    kept = keepLines(kept, entry);
    if (!state.open) {
      stale = true; // built when the console opens
      return;
    }
    drawLine(entry);
    while (lines.childNodes.length > kept.length) lines.removeChild(lines.firstChild);
    lines.scrollTop = lines.scrollHeight;
  }

  input.addEventListener('keydown', (ev) => {
    if (ev.key !== 'Enter') return;
    const text = input.value.trim();
    if (!text) return;
    ev.preventDefault();
    input.value = '';
    line('you', text);
    if (!host.ask(text)) line('note', t('console_not_ready'));
  });
  bar.addEventListener('click', () => api.toggle());
  document.addEventListener('keydown', (ev) => {
    if (!isConsoleKey(ev)) return;
    ev.preventDefault();
    api.toggle();
  });

  const api = {
    el,
    toggle(force) {
      state.open = force === undefined ? !state.open : force;
      if (state.open && stale) drawAll();
      paint();
      if (state.open && state.tab === 'assistant') input.focus();
    },
    isOpen: () => state.open,
    // An answer of the assistant arrives (text of the agent's reply): the console shows it too.
    answer(text) {
      line('answer', text, host.rows());
    },
    refreshLogs: () => paint(),
  };
  paint();
  return api;
}
