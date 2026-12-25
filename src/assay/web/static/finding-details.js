// The drawing of the teaching block (finding-details S1, S2): one card per section of
// `teachingSections` (finding-details-model.js), used by the finding page above its tabs and by the
// preview drawer. Every text goes in with textContent; a link is an anchor only through
// `officialAnchor`. The generated fix guide stays in the Code/Fix card of the finding page.
import { add, card, h } from './dom.js';
import { officialAnchor } from './official-link.js';
import { t } from './i18n.js';

function words(item) {
  if (item.key) return t(item.key, item.vars || {});
  return item.text || '';
}

// A text of the teaching block: its labels (general guidance, not verified, the tool's own text) are
// each in their own element on a line of their own, and the words are in `.td-body`, so a label is
// never run into the text it labels.
function textNode(item) {
  const p = h('p', 'td-text' + (item.general ? ' td-general' : '') + (item.mono ? ' mono td-mono' : ''));
  if (item.general) add(p, h('span', 'badge td-tag', t('td_general')));
  if (item.unverified) add(p, h('span', 'badge td-tag', t('td_unverified')));
  if (item.fromTool) add(p, h('span', 'badge td-tag', t('td_tool_text')));
  add(p, h('span', 'td-body', item.type === 'key' ? t(item.key, item.vars || {}) : item.text));
  return p;
}

function rowValue(value) {
  return value && typeof value === 'object' ? t(value.key, value.vars || {}) : String(value);
}

function rowsNode(rows) {
  const list = h('dl', 'fp-facts td-rows');
  for (const [key, value] of rows) {
    const shown = key === 'td_pkg_relation' ? t('td_pkg_' + value) : rowValue(value);
    add(list, h('dt', null, t(key)), h('dd', 'mono', shown));
  }
  return list;
}

function packageNode(item) {
  const box = h('div', 'td-package');
  if (item.installed) {
    const line = item.fixed ? t('td_pkg_versions', { installed: item.installed, fixed: item.fixed })
      : t('td_pkg_versions_nofix', { installed: item.installed });
    add(box, h('p', 'td-versions mono', line));
  }
  add(box, rowsNode(item.rows));
  for (const line of item.lines || []) add(box, h('p', 'muted td-note', t(line.key)));
  return box;
}

function refsNode(item) {
  const box = h('div', 'td-refs');
  if (item.rows.length) add(box, rowsNode(item.rows));
  const shown = [...item.links.map((l) => ({ kind: l.kind, id: l.id, url: l.url })),
    ...item.urls.map((u) => ({ kind: 'ref', id: u, url: u }))];
  if (shown.length) {
    const list = h('ul', 'td-links');
    for (const link of shown) {
      add(list, add(h('li', 'mono'), officialAnchor(link, 'fp-intel-link') || document.createTextNode(String(link.id))));
    }
    add(box, list);
  }
  return box;
}

function itemNode(item) {
  switch (item.type) {
    case 'text': return textNode(item);
    case 'key': return item.note ? h('p', 'muted td-note', words(item)) : textNode(item);
    case 'list': {
      const wrap = h('div', 'td-list');
      if (item.titleKey) add(wrap, h('h3', 'fp-sub', t(item.titleKey)));
      const ul = h('ul');
      for (const line of item.items) add(ul, h('li', null, line));
      return add(wrap, ul);
    }
    case 'whys': {
      const wrap = h('div', 'td-why');
      add(wrap, h('h3', 'fp-sub', t('td_why_title')));
      const ul = h('ul');
      for (const w of item.items) {
        const vars = w.key === 'td_why_severity' ? { severity: t('severity_' + w.vars.severity) } : w.vars || {};
        add(ul, h('li', null, w.key ? t(w.key, vars) : w.text));
      }
      return add(wrap, ul);
    }
    case 'rows': return rowsNode(item.rows);
    case 'package': return packageNode(item);
    case 'refs': return refsNode(item);
    default: return null;
  }
}

// One card for a section; the heading is the section's own title.
export function sectionCard(section) {
  const box = card(null, 'fp-card td-card td-' + section.id);
  add(box, h('h2', 'fp-heading', t('td_title_' + section.id)));
  for (const item of section.items) add(box, itemNode(item));
  return box;
}

// The block of all the sections; `only` limits it to some ids (the drawer's summary).
export function teachingBlock(sections) {
  const wrap = h('div', 'td-block');
  wrap.setAttribute('aria-label', t('td_page_label'));
  for (const s of sections) add(wrap, sectionCard(s));
  return wrap;
}

// The drawer's short summary: first lines of what happened, the fix and the priority reasons.
export function summaryBlock(summary) {
  const wrap = h('div', 'td-summary');
  const part = (titleKey, items) => {
    if (!items.length) return;
    const sec = h('section', 'td-part');
    if (titleKey) add(sec, h('h3', 'pv-sub', t(titleKey)));
    for (const item of items) add(sec, itemNode(item));
    add(wrap, sec);
  };
  part('td_title_happened', summary.happened);
  part('td_title_fix', summary.fix);
  part(null, summary.why);
  return wrap;
}
