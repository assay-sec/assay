// The command palette and the shortcut list (web-redesign S1, criteria 15, 17, 69). Both are modal
// dialogs: role="dialog", the focus moves in, is trapped inside and goes back to the element that
// had it when the dialog closes. The search itself is palette-model.js. Every label goes into the
// page with textContent.
import { add, clear, h } from './dom.js';
import { icon } from './icons.js';
import { t } from './i18n.js';
import { buildGroups, flatten, moveSelection } from './palette-model.js';
import { SHORTCUTS } from './shell-model.js';

let current = null; // { close } of the open dialog

export function dialogOpen() {
  return current !== null;
}

export function closeDialog() {
  if (current) current.close();
}

const FOCUSABLE = 'button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])';

function focusables(root) {
  return Array.from(root.querySelectorAll(FOCUSABLE)).filter((e) => !e.disabled && e.offsetParent !== null);
}

// A modal shell: overlay + dialog. Returns { overlay, dialog, close }.
export function modal(label, cls) {
  closeDialog();
  const before = document.activeElement;
  const overlay = h('div', 'overlay');
  const dialog = h('div', 'dialog ' + cls);
  dialog.setAttribute('role', 'dialog');
  dialog.setAttribute('aria-modal', 'true');
  dialog.setAttribute('aria-label', label);
  add(overlay, dialog);
  const close = () => {
    if (current === api) current = null;
    overlay.remove();
    document.removeEventListener('keydown', onKey, true);
    if (before && typeof before.focus === 'function' && document.contains(before)) before.focus();
  };
  const onKey = (ev) => {
    if (ev.key === 'Escape') {
      ev.preventDefault();
      ev.stopPropagation();
      close();
    } else if (ev.key === 'Tab') {
      const items = focusables(dialog);
      if (!items.length) {
        ev.preventDefault();
        return;
      }
      const first = items[0];
      const last = items[items.length - 1];
      if (ev.shiftKey && (document.activeElement === first || !dialog.contains(document.activeElement))) {
        ev.preventDefault();
        last.focus();
      } else if (!ev.shiftKey && (document.activeElement === last || !dialog.contains(document.activeElement))) {
        ev.preventDefault();
        first.focus();
      }
    }
  };
  const api = { overlay, dialog, close };
  overlay.addEventListener('mousedown', (ev) => {
    if (ev.target === overlay) close();
  });
  document.addEventListener('keydown', onKey, true);
  document.body.appendChild(overlay);
  current = api;
  return api;
}

// ctx: { actions: [{id, label, icon}], runs: [{id, label, hint}], findings?: [...],
//        onAction(id), onRun(id), onFinding?(id) }
export function openPalette(ctx) {
  const { dialog, close } = modal(t('palette_label'), 'palette');
  const field = h('input', 'palette-input');
  field.type = 'text';
  field.placeholder = t('palette_placeholder');
  field.setAttribute('role', 'combobox');
  field.setAttribute('aria-expanded', 'true');
  field.setAttribute('aria-controls', 'palette-list');
  field.setAttribute('aria-label', t('palette_label'));
  field.autocomplete = 'off';
  const head = add(h('div', 'palette-head'), icon('search', { size: 18 }), field);
  const list = h('div', 'palette-list');
  list.id = 'palette-list';
  list.setAttribute('role', 'listbox');
  add(dialog, head, list);

  const titles = {
    actions: t('palette_actions'), runs: t('palette_runs'), findings: t('palette_findings'),
    ask: ctx.asks ? t('palette_ask') : null, goto: ctx.asks ? t('palette_goto') : null,
  };
  let flat = [];
  let selected = 0;

  function paint() {
    clear(list);
    const groups = buildGroups({
      query: field.value, actions: ctx.actions, runs: ctx.runs, findings: ctx.findings, asks: ctx.asks,
    }, titles);
    flat = flatten(groups);
    if (flat.length === 0) {
      add(list, h('div', 'palette-empty', t('palette_none')));
      field.removeAttribute('aria-activedescendant');
      return;
    }
    selected = Math.min(selected, flat.length - 1);
    let index = 0;
    for (const group of groups) {
      add(list, h('div', 'palette-group', group.title));
      for (const item of group.items) {
        const at = index;
        const row = h('div', 'palette-item' + (at === selected ? ' active' : ''));
        row.id = 'palette-opt-' + at;
        row.setAttribute('role', 'option');
        row.setAttribute('aria-selected', at === selected ? 'true' : 'false');
        if (item.icon) add(row, icon(item.icon, { size: 16 }));
        add(row, h('span', 'palette-label', item.label));
        if (item.hint) add(row, h('span', 'palette-hint', item.hint));
        row.addEventListener('mousemove', () => {
          if (selected !== at) {
            selected = at;
            paint();
          }
        });
        row.addEventListener('click', () => run(at));
        add(list, row);
        index += 1;
      }
    }
    field.setAttribute('aria-activedescendant', 'palette-opt-' + selected);
    const active = list.querySelector('.active');
    if (active && active.scrollIntoView) active.scrollIntoView({ block: 'nearest' });
  }

  function run(at) {
    const entry = flat[at];
    if (!entry) return;
    close();
    if (entry.group === 'ask') ctx.onAsk(entry.item.text);
    else if (entry.group === 'actions') ctx.onAction(entry.item.id);
    else if (entry.group === 'runs') ctx.onRun(entry.item.id);
    else if (ctx.onFinding) ctx.onFinding(entry.item.id);
  }

  field.addEventListener('input', () => {
    selected = 0;
    paint();
  });
  field.addEventListener('keydown', (ev) => {
    if (ev.key === 'ArrowDown' || ev.key === 'ArrowUp') {
      ev.preventDefault();
      selected = moveSelection(selected, flat.length, ev.key);
      paint();
    } else if (ev.key === 'Enter') {
      ev.preventDefault();
      run(selected);
    }
  });
  paint();
  field.focus();
}

// The list of keyboard shortcuts (the `?` key).
export function openHelp() {
  const { dialog, close } = modal(t('help_title'), 'help');
  const top = h('div', 'dialog-head');
  const closeButton = h('button', 'icon-btn');
  closeButton.type = 'button';
  closeButton.title = t('help_close');
  closeButton.setAttribute('aria-label', t('help_close'));
  add(closeButton, icon('x'));
  closeButton.addEventListener('click', close);
  add(top, h('h2', null, t('help_title')), closeButton);
  const table = h('table', 'help-table');
  const body = h('tbody');
  for (const [keys, text] of SHORTCUTS) {
    const row = h('tr');
    const cell = h('th', 'help-keys');
    cell.scope = 'row';
    keys.forEach((k, i) => {
      if (i) add(cell, h('span', 'help-or', '/'));
      add(cell, h('kbd', null, k));
    });
    add(row, cell, h('td', null, t(text)));
    add(body, row);
  }
  add(table, body);
  add(dialog, top, table);
  closeButton.focus();
}
