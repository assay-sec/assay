// The tabs of the finding page (enterprise-ui S3, criterion 12): Proof, Exchanges, How it was
// found, Code/Fix and History. A tab with nothing recorded is hidden; the first visible one is
// open. The rules (`visibleTabs`, `nextTab`) are pure and tested in Node; the buttons and the
// panels are built from nodes with textContent only.
import { add, h } from './dom.js';
import { t } from './i18n.js';

export const TAB_IDS = ['proof', 'exchanges', 'found', 'code', 'history'];

// The ids of `tabs` ([{ id, filled }]) that have content, in order.
export function visibleTabs(tabs) {
  return tabs.filter((tab) => tab.filled).map((tab) => tab.id);
}

// The tab that is open after `current`: the same one while it is visible, else the first visible.
export function openTab(current, visible) {
  if (visible.includes(current)) return current;
  return visible.length ? visible[0] : null;
}

// The neighbour a key moves to (arrows wrap, Home and End jump), or null for another key.
export function nextTab(current, visible, key) {
  if (!visible.length) return null;
  const at = Math.max(0, visible.indexOf(current));
  if (key === 'ArrowRight') return visible[(at + 1) % visible.length];
  if (key === 'ArrowLeft') return visible[(at - 1 + visible.length) % visible.length];
  if (key === 'Home') return visible[0];
  if (key === 'End') return visible[visible.length - 1];
  return null;
}

// defs: [{ id, label (i18n key), panel (a node) }]. A panel with no child is empty. `refresh()`
// looks again (content arrives later, e.g. the proof route) and returns the visible ids.
export function createTabs(defs) {
  const el = h('div', 'fp-tabs');
  const list = h('div', 'fp-tablist');
  list.setAttribute('role', 'tablist');
  list.setAttribute('aria-label', t('fp_tabs_label'));
  add(el, list);
  const buttons = new Map();
  let current = null;
  let visible = [];

  function show(id) {
    current = id;
    for (const def of defs) {
      const on = def.id === id;
      const b = buttons.get(def.id);
      b.setAttribute('aria-selected', on ? 'true' : 'false');
      b.tabIndex = on ? 0 : -1;
      def.panel.hidden = !on;
    }
  }

  for (const def of defs) {
    const b = h('button', 'fp-tab', t(def.label));
    b.type = 'button';
    b.id = 'fp-tab-' + def.id;
    b.setAttribute('role', 'tab');
    b.setAttribute('aria-controls', 'fp-panel-' + def.id);
    b.addEventListener('click', () => show(def.id));
    b.addEventListener('keydown', (ev) => {
      const next = nextTab(current, visible, ev.key);
      if (!next) return;
      ev.preventDefault();
      show(next);
      buttons.get(next).focus();
    });
    buttons.set(def.id, b);
    def.panel.id = 'fp-panel-' + def.id;
    def.panel.className += ' fp-tabpanel';
    def.panel.setAttribute('role', 'tabpanel');
    def.panel.setAttribute('aria-labelledby', b.id);
    add(list, b);
    add(el, def.panel);
  }

  function refresh() {
    visible = visibleTabs(defs.map((d) => ({ id: d.id, filled: d.panel.children.length > 0 })));
    for (const def of defs) buttons.get(def.id).hidden = !visible.includes(def.id);
    const open = openTab(current, visible);
    if (open) show(open);
    return visible;
  }
  refresh();
  return { el, refresh, show, visible: () => visible.slice(), current: () => current };
}
