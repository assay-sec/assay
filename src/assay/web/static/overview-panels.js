// The panels of the Overview in the direction-C layout (enterprise-ui S1): the gate header, the KPI
// row, the severity trend, Fix first, tool coverage, the ATT&CK tactic strip and the top findings.
// The data comes from the run's own routes; a panel whose data the run does not have is left out.
// Every text goes in with textContent; the bars are SVG elements made with createElementNS.
import { add, clear, h } from './dom.js';
import { icon } from './icons.js';
import { t } from './i18n.js';
import {
  atOrAbove, coverageRows, coverageWindow, deltaDirection, deltaText, deltaTone, fixFirst, reproducedCount,
  SEVERITIES, tacticStrip, toolFindingCounts, toolName, toolsSummary, topWithRows, trendBars,
} from './overview-model.js';
import { tacticLabel } from './attackmap-model.js';
import { stateLabel } from './state-label.js';

const SVG = 'http://www.w3.org/2000/svg';

function panel(title, sub, cls) {
  const box = h('section', 'panel-c ' + (cls || ''));
  const head = h('div', 'panel-c-head');
  add(head, h('h2', 'panel-c-title', title));
  if (sub) add(head, h('span', 'panel-c-sub mono', sub));
  add(box, head);
  return box;
}

function th(label, cls) {
  const e = h('th', cls || null, label);
  e.scope = 'col';
  return e;
}

export function gateHeader(ov) {
  const run = ov.run;
  const box = h('section', 'gate-head gate-' + run.gate);
  const n = atOrAbove(ov.counts, run.fail_on);
  const left = h('div', 'gate-head-main');
  add(left, h('span', 'gate-pill', t('gate_' + run.gate)));
  const total = SEVERITIES.reduce((s, k) => s + (ov.counts[k] || 0), 0);
  const title = n === null
    ? t('gate_no_limit', { n: total })
    : t('gate_at_or_above', { n, level: t('severity_' + run.fail_on) });
  add(left, h('h1', 'gate-head-title', title));
  const meta = h('div', 'gate-head-meta mono');
  add(meta, h('span', null, 'fail_on: '), h('strong', null, run.fail_on ? run.fail_on : t('not_recorded')));
  const tools = toolsSummary(ov.coverage);
  if (tools.total) add(meta, h('span', null, ' tools: '), h('strong', null, tools.ran + '/' + tools.total));
  add(box, left, meta);
  return box;
}

export function kpiRow(ctx, ov, rows) {
  const wrap = h('div', 'kpi-row');
  for (const sev of SEVERITIES) {
    const n = ov.counts[sev] || 0;
    const delta = ov.delta ? ov.delta[sev] : null;
    const c = h('button', 'kpi sev-' + sev);
    c.type = 'button';
    const text = deltaText(delta);
    c.setAttribute('aria-label', t('sev_card_label', {
      name: t('severity_' + sev), n, delta: text === null ? t('first_run') : text,
    }));
    c.addEventListener('click', () => ctx.go('findings', { sev }));
    add(c, h('span', 'kpi-label', t('severity_' + sev)), h('span', 'kpi-num sev-text', n));
    if (text !== null && delta) {
      const dir = deltaDirection(delta);
      const d = h('span', 'kpi-delta tone-' + deltaTone(delta));
      add(d, icon(dir === 'up' ? 'arrow-up' : 'arrow-down', { size: 12 }), h('span', null, text),
        h('span', 'sr-only', ' ' + t('vs_previous')));
      add(c, d);
    }
    add(wrap, c);
  }
  const fresh = ov.previous ? ov.changes.entered : null;
  const neu = h('button', 'kpi kpi-new');
  neu.type = 'button';
  if (fresh !== null) neu.addEventListener('click', () => ctx.go('findings', { change: 'new' }));
  add(neu, h('span', 'kpi-label', t('kpi_new')),
    h('span', 'kpi-num', fresh === null ? '—' : '+' + fresh));
  add(wrap, neu);
  if (rows) {
    const hunt = h('button', 'kpi kpi-hunt');
    hunt.type = 'button';
    hunt.addEventListener('click', () => ctx.go('hunt', {}));
    add(hunt, h('span', 'kpi-label', t('kpi_reproduced')), h('span', 'kpi-num', reproducedCount(rows)));
    add(wrap, hunt);
  }
  return wrap;
}

function svg(name, attrs) {
  const e = document.createElementNS(SVG, name);
  for (const k of Object.keys(attrs || {})) e.setAttribute(k, String(attrs[k]));
  return e;
}

// Stacked bars of the severities, one per run, the opened run marked; a bar's title says its numbers.
export function trendCard(trends, openedId) {
  const bars = trendBars(trends && trends.runs, 10);
  const box = panel(t('trend_title', { n: bars.length }), null, 'trend-panel');
  const legend = h('div', 'trend-legend');
  for (const sev of SEVERITIES) {
    add(legend, add(h('span', 'trend-key sev-' + sev), h('i', 'swatch-dot'), h('span', null, t('severity_' + sev))));
  }
  box.firstChild.appendChild(legend);
  if (bars.length < 2) {
    add(box, h('p', 'muted panel-c-empty', t('trends_need_two')));
    return box;
  }
  const W = 1000;
  const H = 190;
  const base = 160;
  const top = 12;
  const max = Math.max(1, ...bars.map((b) => b.total));
  const slot = W / bars.length;
  const bw = Math.min(56, slot * 0.5);
  const chart = svg('svg', {
    viewBox: '0 0 ' + W + ' ' + H, class: 'trend-chart', role: 'img',
    'aria-label': t('trend_title', { n: bars.length }),
  });
  chart.appendChild(svg('line', { x1: 0, x2: W, y1: base, y2: base, class: 'trend-axis' }));
  bars.forEach((b, i) => {
    const x = i * slot + (slot - bw) / 2;
    const g = svg('g', { class: 'trend-bar' + (b.id === openedId ? ' current' : '') });
    const tip = svg('title', {});
    tip.textContent = b.label + ': ' + SEVERITIES.map((s) => t('severity_' + s) + ' ' + b.counts[s]).join(', ');
    g.appendChild(tip);
    let y = base;
    for (const sev of ['info', 'low', 'medium', 'high', 'critical']) {
      const height = ((base - top) * b.counts[sev]) / max;
      if (height <= 0) continue;
      y -= height;
      g.appendChild(svg('rect', { x, y, width: bw, height, class: 'seg sev-' + sev }));
    }
    const label = svg('text', { x: x + bw / 2, y: H - 8, class: 'trend-label', 'text-anchor': 'middle' });
    label.textContent = b.label;
    g.appendChild(label);
    chart.appendChild(g);
  });
  add(box, chart);
  return box;
}

export function fixFirstCard(ctx, fixes) {
  const items = fixFirst(fixes && fixes.items, 5);
  const box = panel(t('fixfirst_title'), items.length ? t('fixfirst_sub', { n: items.length }) : null, 'fix-panel');
  if (!items.length) {
    box.classList.add('is-empty');
    add(box.firstChild, h('span', 'muted panel-c-empty-inline', t('fixes_empty')));
    return box;
  }
  const table = h('table', 'tbl-c');
  const head = h('tr');
  add(head, th(t('fixes_col_package')), th(t('fixfirst_col_versions')), th(t('fixfirst_col_closes')));
  add(table, add(h('thead'), head));
  const body = h('tbody');
  for (const item of items) {
    const tr = h('tr');
    add(tr, h('td', 'mono strong', item.package),
      h('td', 'mono muted', item.installed_version + ' → ' + item.fix_version));
    add(tr, add(h('td'), h('span', 'num', (item.fixes || []).length)));
    add(body, tr);
  }
  add(table, body);
  add(box, add(h('div', 'tbl-c-wrap'), table));
  const more = h('button', 'link-btn panel-c-link', t('fixfirst_all'));
  more.type = 'button';
  more.addEventListener('click', () => ctx.go('fixes', {}));
  add(box, more);
  return box;
}

const COVER_LIMIT = 8;

export function toolCoverageCard(ov, rows) {
  const lines = coverageRows(ov.coverage, rows ? toolFindingCounts(rows) : null);
  const sum = toolsSummary(ov.coverage);
  const box = panel(t('coverage_title'), sum.total ? sum.ran + '/' + sum.total : null, 'cover-panel');
  const wrap = h('div', 'tbl-c-wrap');
  add(box, wrap);
  let all = false;
  const toggle = h('button', 'link-btn panel-c-link');
  toggle.type = 'button';
  function paint() {
    clear(wrap);
    const table = h('table', 'tbl-c');
    const head = h('tr');
    add(head, th(t('col_tool')), th(t('col_kind')), th(t('col_status')));
    if (rows) add(head, th(t('col_findings'), 'num'));
    add(table, add(h('thead'), head));
    const body = h('tbody');
    const win = coverageWindow(lines, COVER_LIMIT, all);
    for (const line of win.shown) {
      const tr = h('tr');
      const status = h('span', 'status-dot status-' + line.status, t('coverage_' + line.status));
      if (line.reason) status.title = line.reason;
      add(tr, h('td', 'strong', toolName(line.tool)),
        h('td', 'muted kinds', line.kinds.map((k) => t('kind_' + k)).join(', ')), add(h('td'), status));
      if (rows) add(tr, h('td', 'num mono', line.findings));
      add(body, tr);
    }
    add(table, body);
    add(wrap, table);
    toggle.hidden = lines.length <= COVER_LIMIT;
    toggle.textContent = all ? t('coverage_fewer') : t('coverage_all', { n: lines.length });
  }
  toggle.addEventListener('click', () => {
    all = !all;
    paint();
  });
  paint();
  add(box, toggle);
  return box;
}

export function tacticCard(ctx, attack) {
  const strip = tacticStrip(attack);
  if (!strip.length) return null;
  const box = panel(t('tactics_title'), t('tactics_sub', { n: strip.length }), 'tactic-panel');
  const row = h('div', 'tactic-strip');
  for (const item of strip) {
    const b = h('button', 'tactic-cell');
    b.type = 'button';
    add(b, h('span', 'tactic-name', tacticLabel(item.tactic, t)), h('span', 'tactic-count mono', item.count));
    b.title = tacticLabel(item.tactic, t);
    b.addEventListener('click', () => ctx.go('attack', {}));
    add(row, b);
  }
  add(box, row);
  return box;
}

export function topFindingsCard(ctx, ov, rows) {
  const total = SEVERITIES.reduce((s, k) => s + (ov.counts[k] || 0), 0);
  const box = panel(t('top_findings_title'), null, 'top-panel');
  const all = h('button', 'link-btn panel-c-link-top', t('view_all_findings', { n: total }));
  all.type = 'button';
  all.addEventListener('click', () => ctx.go('findings', {}));
  box.firstChild.appendChild(all);
  const items = topWithRows(ov.top, rows, 8);
  if (!items.length) {
    add(box, h('p', 'muted panel-c-empty', t('top_none')));
    return box;
  }
  const table = h('table', 'tbl-c');
  const head = h('tr');
  add(head, th(t('col_severity')), th(t('col_title')), th(t('col_location')), th(t('col_tools')), th(t('col_state')));
  add(table, add(h('thead'), head));
  const body = h('tbody');
  for (const f of items) {
    const tr = h('tr', 'row-link');
    tr.tabIndex = 0;
    const open = () => ctx.go('finding', { id: f.id });
    tr.addEventListener('click', open);
    tr.addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter') open();
    });
    add(tr, add(h('td'), h('span', 'sev-pill sev-' + f.severity, t('severity_' + f.severity))),
      h('td', 'cell-title', f.title), h('td', 'mono muted cell-where', f.where),
      h('td', 'muted cell-tools', (f.tools || []).join(', ')),
      add(h('td', 'cell-state'), f.state ? h('span', 'state-pill', stateLabel(f.state)) : null));
    add(body, tr);
  }
  add(table, body);
  add(box, add(h('div', 'tbl-c-wrap'), table));
  return box;
}
