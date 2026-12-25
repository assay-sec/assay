// The Overview view (web-redesign S2): the gate, severity cards with the change against the previous
// run, the trend charts, what changed, the top risky items and the coverage of the tools. The
// numbers come from `GET /api/runs/<run>/overview` and `GET /api/trends`. Every text goes in with
// textContent.
import { add, card, h } from './dom.js';
import { icon } from './icons.js';
import { t } from './i18n.js';
import {
  fixFirstCard, gateHeader, kpiRow, tacticCard, toolCoverageCard, topFindingsCard, trendCard,
} from './overview-panels.js';
import { moreCount, uncoveredKinds } from './overview-model.js';
import { shortCommit, shortDate } from './shell-model.js';
import { expiringSoon } from './suppress-model.js';

export function viewHeader(title, hint) {
  const head = h('div', 'view-head');
  add(head, h('h1', 'view-title', title));
  if (hint) add(head, h('p', 'view-hint', hint));
  return head;
}

// "2026-11-16 10:20 · abc1234": the run compared with, by its date and commit, never its raw id
function previousLabel(prev) {
  const when = prev.date ? shortDate(prev.date) : shortDate(prev.id);
  return prev.commit ? when + ' · ' + shortCommit(prev.commit) : when;
}

// The suppressions of the run: how many are out of the gate and the ones that end soon (each
// opens its finding), or "No suppressions".
function suppressionsCard(ctx, ov) {
  const box = card(t('sup_card_title'), 'sup-card');
  const sup = ov.suppressed;
  if (!sup) {
    add(box, h('p', 'muted', t('sup_card_none')));
    return box;
  }
  add(box, h('p', 'card-sub muted', t('sup_card_summary', {
    n: sup.count, m: sup.expiring, days: sup.within_days, k: sup.expired,
  })));
  const soon = expiringSoon(sup);
  if (!soon.length) {
    add(box, h('p', 'muted', t('sup_soon_none')));
    return box;
  }
  add(box, h('h3', 'list-title', t('sup_soon')));
  const list = h('ul', 'items');
  for (const i of soon) {
    const li = itemRow(ctx, { id: i.id, title: i.title, severity: i.severity, where: i.reason || '' }, true,
      t('sup_until_day', { day: i.until }));
    add(list, li);
  }
  add(box, list);
  return box;
}

// The noise groups of the run: shown against total, each hint with its count and signal codes, and
// the link to the findings with the likely-noise group open (false-positive-reduction S3).
function noiseCard(ctx, ov) {
  const noise = ov.noise;
  if (!noise) return null;
  const box = card(t('noise_card_title'), 'noise-card');
  add(box, h('p', 'card-sub muted', t('noise_card_sub', { m: noise.shown, total: noise.total })),
    h('p', 'muted', t('noise_card_hint')));
  const list = h('ul', 'items noise-groups');
  for (const g of noise.groups) {
    const li = h('li', 'item noise-line hint-' + g.hint);
    const codes = Object.entries(g.signals).map(([c, n]) => t('noise_sig_' + c) + ' ' + n).join(', ');
    add(li, add(h('span', 'item-text'),
      h('strong', null, t('noise_group_line', { hint: t('noise_hint_' + g.hint), n: g.count })),
      h('span', 'item-where muted', codes)));
    add(list, li);
  }
  add(box, list);
  const open = h('button', 'btn small', t('noise_show'));
  open.type = 'button';
  open.addEventListener('click', () => ctx.go('findings', { noise: '1' }));
  add(box, open);
  return box;
}

function link(ctx, f) {
  const b = h('button', 'item-link', f.title);
  b.type = 'button';
  b.addEventListener('click', () => ctx.go('finding', { id: f.id }));
  return b;
}

function itemRow(ctx, f, linked, extra) {
  const row = h('li', 'item sev-' + f.severity);
  const dot = h('i', 'dot');
  const name = h('span', 'sr-only', t('severity_' + f.severity));
  const title = linked ? link(ctx, f) : h('span', 'item-link', f.title);
  const where = h('span', 'item-where muted', extra ? extra + ' · ' + f.where : f.where);
  add(row, dot, name, add(h('span', 'item-text'), title, where));
  return row;
}

function changesCard(ctx, ov) {
  const box = card(t('changes_title'), 'changes-card');
  if (!ov.previous) {
    add(box, h('p', 'muted', t('changes_first')));
    return box;
  }
  add(box, h('p', 'card-sub muted', t('changes_since', { id: previousLabel(ov.previous) })));
  const ch = ov.changes;
  const tiles = h('div', 'tiles');
  const specs = [
    ['entered', ch.entered, 'new'], ['left', ch.left, null], ['changed', ch.changed, 'severity'],
  ];
  for (const [key, n, change] of specs) {
    const tile = h(change ? 'button' : 'div', 'tile tile-' + key);
    if (change) {
      tile.type = 'button';
      tile.addEventListener('click', () => ctx.go('findings', { change }));
    }
    add(tile, h('span', 'tile-count', n), h('span', 'tile-label', t('changes_' + key)));
    add(tiles, tile);
  }
  add(box, tiles);
  for (const [key, n] of specs) {
    const items = ov.changes.items[key];
    if (!items.length) continue;
    add(box, h('h3', 'list-title', t('changes_' + key)));
    const list = h('ul', 'items');
    for (const f of items) {
      const extra = key === 'changed' ? t('severity_' + f.from) + ' → ' + t('severity_' + f.to) : '';
      add(list, itemRow(ctx, f, key !== 'left', extra));
    }
    add(box, list);
    const more = moreCount(n, items.length);
    if (more) add(box, h('p', 'muted more', t('changes_more', { n: more })));
  }
  return box;
}

// ctx: { el, overview (GET /api/runs/<run>/overview), rows (the flat report rows or null), fixes,
// attack, trends (each null when its route failed), runs, params, api, go(view, params) }
export function renderOverview(ctx) {
  const ov = ctx.overview;
  const rows = ctx.rows || null;
  add(ctx.el, gateHeader(ov), kpiRow(ctx, ov, rows), trendCard(ctx.trends, ov.run.id));
  const fix = fixFirstCard(ctx, ctx.fixes);
  const pair = h('div', 'two-col overview-pair' + (fix.classList.contains('is-empty') ? ' fix-empty' : ''));
  add(ctx.el, add(pair, fix, toolCoverageCard(ov, rows)));
  for (const { kind } of uncoveredKinds(ov.coverage)) {
    const warn = h('p', 'cover-warn');
    add(warn, icon('alert', { size: 14 }), h('span', null, t('coverage_uncovered', { kind: t('kind_' + kind) })));
    add(ctx.el, warn);
  }
  add(ctx.el, tacticCard(ctx, ctx.attack), topFindingsCard(ctx, ov, rows));
  add(ctx.el, add(h('div', 'two-col'), changesCard(ctx, ov), suppressionsCard(ctx, ov)), noiseCard(ctx, ov));
}
