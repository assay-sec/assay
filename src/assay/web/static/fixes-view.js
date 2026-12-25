// The Upgrades view (osv-native S3): the ranked dependency upgrades of one run, from
// `GET /api/runs/{run}/fixes`. Read-only advice. Every text comes from the run and goes in with
// textContent only. ctx: { el, data: { run, items, computed } }
import { add, card, clear, h, notice } from './dom.js';
import { t } from './i18n.js';
import { viewHeader } from './overview.js';

export function summaryCounts(items) {
  const upgrades = items.filter((i) => i.fix_version !== null);
  const closed = upgrades.reduce((n, i) => n + i.fixes.length, 0);
  const total = items.reduce((n, i) => n + i.fixes.length + i.unfixed.length, 0);
  return { upgrades: upgrades.length, closed, total };
}

function cell(text, cls) {
  return h('td', cls || null, text);
}

function row(item) {
  const tr = h('tr');
  const name = h('td');
  add(name, h('strong', null, item.package), h('div', 'muted', item.path));
  add(tr, name, cell(item.installed_version, 'num'));
  add(tr, cell(item.fix_version === null ? t('fixes_no_fix') : item.fix_version, 'num'));
  const closes = h('td', 'num', item.fixes.length ? String(item.fixes.length) : '\u2014');
  if (item.unfixed.length) add(closes, h('div', 'muted', t('fixes_unfixed', { n: item.unfixed.length })));
  add(tr, closes, cell(item.major_bump ? t('fixes_major') : ''), cell(item.carried_by || ''));
  return tr;
}

export function renderFixes(ctx) {
  clear(ctx.el);
  const items = ctx.data.items || [];
  add(ctx.el, viewHeader(t('fixes_title'), t('fixes_hint')));
  if (!items.length) {
    add(ctx.el, notice('info', t('fixes_empty'), '', null));
    return;
  }
  const box = card(null, 'fixes-card');
  add(box, h('p', 'muted', t('fixes_summary', summaryCounts(items))));
  const table = h('table', 'diff fixes-table');
  const head = h('tr');
  for (const label of [
    t('fixes_col_package'), t('fixes_col_installed'), t('fixes_col_fix'), t('fixes_col_closes'),
    t('fixes_col_major'), t('fixes_col_via'),
  ]) {
    const th = h('th', null, label);
    th.scope = 'col';
    add(head, th);
  }
  add(table, head);
  for (const item of items) add(table, row(item));
  add(box, table);
  add(ctx.el, box);
}
