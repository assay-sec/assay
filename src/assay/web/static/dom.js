// Small DOM helpers shared by the views (web-redesign). Every text goes in with textContent, never
// as HTML. Form fields get an id and a name so the browser never warns about unnamed fields.
import { icon } from './icons.js';

let fieldSeq = 0;

export function h(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined && text !== null) e.textContent = String(text);
  if (tag === 'input' || tag === 'select' || tag === 'textarea') {
    fieldSeq += 1;
    e.id = 'field-' + fieldSeq;
    e.name = e.id;
  }
  return e;
}

export function add(parent, ...children) {
  for (const c of children) if (c) parent.appendChild(c);
  return parent;
}

export function clear(e) {
  while (e.firstChild) e.removeChild(e.firstChild);
}

// A button with an optional icon and text; `label` is also its accessible name.
export function button(label, options = {}) {
  const b = h('button', options.cls || 'btn');
  b.type = 'button';
  if (options.icon) add(b, icon(options.icon));
  if (options.text !== false) add(b, h('span', 'btn-text', label));
  else b.setAttribute('aria-label', label);
  if (options.title !== false) b.title = label;
  if (options.onClick) b.addEventListener('click', options.onClick);
  return b;
}

// A card: a bordered surface with an optional heading.
export function card(title, cls) {
  const c = h('section', 'card' + (cls ? ' ' + cls : ''));
  if (title) add(c, h('h2', 'card-title', title));
  return c;
}

// A message block for an empty or failed view, with an optional action button.
export function notice(kind, title, text, action) {
  const box = h('div', 'notice notice-' + kind);
  const ic = icon(kind === 'error' ? 'alert' : kind === 'ok' ? 'check' : 'search', { size: 20 });
  add(box, ic, add(h('div', 'notice-body'), h('strong', null, title), text ? h('p', null, text) : null));
  if (action) add(box, action);
  return box;
}

// The grey blocks shown while a view loads for more than 150 ms.
export function skeleton(rows = 4) {
  const box = h('div', 'skeleton');
  box.setAttribute('aria-hidden', 'true');
  add(box, h('div', 'sk-bar sk-title'));
  const grid = h('div', 'sk-grid');
  for (let i = 0; i < rows; i += 1) add(grid, h('div', 'sk-block'));
  add(box, grid, h('div', 'sk-bar'), h('div', 'sk-bar sk-short'));
  return box;
}
