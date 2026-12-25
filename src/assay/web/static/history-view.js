// The History view (findings-history): the runs table with what is new, fixed and persistent in
// each run, the severity counts over time, and (S3) every finding with its first and last run.
// Every text from a run goes in with textContent, never as HTML, and no link is built from data.
// ctx: { el, history (GET /api/history), params, go(view, params), setParams(params) }
import { add, card, clear, h, notice } from './dom.js';
import { icon } from './icons.js';
import { t } from './i18n.js';
import { chartTable, renderChart } from './charts.js';
import {
  badgesOf, deltaCells, filterFindings, historyNotes, presenceCells, runsNewestFirst, SEVERITIES,
  statusCounts, STATUSES, visibleRows,
} from './history-model.js';
import { viewHeader } from './overview.js';
import { shortCommit, shortDate } from './shell-model.js';

function numberCell(value, cls) {
  return h('td', 'num' + (cls ? ' ' + cls : ''), value === null ? '–' : String(value));
}

function severityChips(counts, suppressed) {
  const wrap = h('div', 'run-counts');
  for (const sev of SEVERITIES) {
    if (!counts[sev]) continue;
    const chip = h('span', 'count-chip sev-' + sev);
    add(chip, h('i', 'dot'), h('span', null, counts[sev]), h('span', 'sr-only', ' ' + t('severity_' + sev)));
    add(wrap, chip);
  }
  if (!wrap.firstChild) add(wrap, h('span', 'muted', t('no_findings')));
  if (suppressed > 0) add(wrap, h('span', 'muted hist-incl', t('hist_incl_suppressed', { n: suppressed })));
  return wrap;
}

function runRow(ctx, run) {
  const tr = h('tr');
  const when = shortDate(run.date || run.id);
  const open = h('button', 'link-btn', when);
  open.type = 'button';
  open.title = t('hist_open_run', { date: when });
  open.addEventListener('click', () => ctx.go('overview', { run: run.id }));
  add(tr, add(h('td'), open));
  add(tr, h('td', 'muted', run.commit ? shortCommit(run.commit) : '–'));
  const gate = h('span', 'gate-chip gate-' + run.gate);
  add(gate, icon(run.gate === 'passed' ? 'check' : 'alert', { size: 12 }), h('span', null, t('gate_' + run.gate)));
  add(tr, add(h('td'), gate));
  const cells = deltaCells(run);
  add(tr, numberCell(cells ? cells.new : null, cells && cells.new ? 'tone-worse' : ''));
  add(tr, numberCell(cells ? cells.fixed : null, cells && cells.fixed ? 'tone-better' : ''));
  add(tr, numberCell(cells ? cells.persistent : null));
  const unverified = numberCell(cells ? cells.unverified : null, cells && cells.unverified ? 'tone-warn' : '');
  if (cells && cells.unverified) unverified.title = t('hist_unverified_hint');
  add(tr, unverified);
  add(tr, numberCell(run.suppressed), numberCell(run.noise), numberCell(run.rejected));
  add(tr, add(h('td'), severityChips(run.counts, run.suppressed)));
  if (!cells) tr.title = t('hist_first_run');
  return tr;
}

function runsCard(ctx, history) {
  const box = card(t('hist_runs_title'), 'hist-runs');
  add(box, h('p', 'muted hist-note', t('hist_counts_hint')));
  const table = h('table', 'diff hist-table');
  const head = h('tr');
  for (const label of [
    t('runs_title'), t('commit'), t('gate_title'), t('hist_col_new'), t('hist_col_fixed'),
    t('hist_col_persistent'), t('hist_col_unverified'), t('hist_col_suppressed'), t('hist_col_noise'),
    t('hist_col_rejected'), t('hist_col_severity'),
  ]) {
    const th = h('th', null, label);
    th.scope = 'col';
    add(head, th);
  }
  add(table, add(h('thead'), head));
  const body = h('tbody');
  for (const run of runsNewestFirst(history.runs)) add(body, runRow(ctx, run));
  add(table, body);
  add(box, add(h('div', 'tablewrap'), table));
  return box;
}

function severityChart(ctx, history) {
  const runs = history.runs;
  const cfg = {
    title: t('chart_by_severity'), kind: 'area', names: SEVERITIES, field: 'counts', runs,
    label: (n) => t('severity_' + n), cls: (n) => 'series-' + n, markers: false, openedId: null,
  };
  const host = h('div', 'trend-grid');
  if (runs.length < 2) {
    const box = card(t('trends_title'), 'chart-card');
    add(box, h('p', 'muted', t('trends_need_two')));
    if (runs.length === 1) add(box, add(h('div', 'tablewrap'), chartTable(cfg)));
    add(host, box);
  } else {
    renderChart(host, cfg);
  }
  return host;
}

// ---- the findings table (S3) ------------------------------------------------------------------

function seenCell(runs, id) {
  const run = runs.find((r) => r.id === id);
  return h('td', 'muted', shortDate(run && run.date ? run.date : id));
}

function presenceStrip(f, total) {
  const strip = h('span', 'pres');
  strip.setAttribute('role', 'img');
  strip.setAttribute('aria-label', t('hist_presence_label', { n: f.runs_present, total }));
  for (const on of presenceCells(f.presence)) add(strip, h('i', on ? 'on' : 'off'));
  return strip;
}

function findingRow(ctx, history, f) {
  const tr = h('tr');
  tr.dataset.status = f.status;
  add(tr, add(h('td'), h('span', 'hist-status status-' + f.status, t('hist_status_' + f.status))));
  const sev = h('span', 'count-chip sev-' + f.severity);
  add(sev, h('i', 'dot'), h('span', null, t('severity_' + f.severity)));
  add(tr, add(h('td'), sev));
  const title = h('button', 'link-btn', f.title);
  title.type = 'button';
  title.title = t('hist_open_finding');
  title.addEventListener('click', () => ctx.go('finding', { id: f.last_id || f.id, run: f.last_seen }));
  const cell = add(h('td', 'hist-title'), title);
  for (const b of badgesOf(f)) add(cell, h('span', 'pill hist-badge badge-' + b, t('hist_b_' + b)));
  add(tr, cell, h('td', 'muted hist-where', f.where));
  add(tr, seenCell(history.runs, f.first_seen), seenCell(history.runs, f.last_seen));
  const total = history.runs.length;
  add(tr, h('td', 'num', t('hist_runs_of', { n: f.runs_present, total })), add(h('td'), presenceStrip(f, total)));
  return tr;
}

function findingsTable(ctx, history, shown, reset) {
  const wrap = h('div', 'tablewrap hist-scroll');
  wrap.tabIndex = 0;
  if (!shown.length) {
    const empty = h('div', 'hist-empty');
    add(empty, h('p', 'muted', t('hist_filter_empty')));
    const all = h('button', 'btn small', t('hist_show_all'));
    all.type = 'button';
    all.addEventListener('click', reset);
    add(empty, all);
    add(wrap, empty);
    return wrap;
  }
  const table = h('table', 'diff hist-table hist-findings');
  const head = h('tr');
  for (const key of [
    'hist_th_status', 'hist_th_severity', 'hist_th_title', 'hist_th_where', 'hist_th_first',
    'hist_th_last', 'hist_th_runs', 'hist_th_presence',
  ]) {
    const th = h('th', null, t(key));
    th.scope = 'col';
    add(head, th);
  }
  add(table, add(h('thead'), head));
  const body = h('tbody');
  for (const f of shown) add(body, findingRow(ctx, history, f));
  add(table, body);
  add(wrap, table);
  return wrap;
}

function findingsCard(ctx, history) {
  const box = card(t('hist_findings_title'), 'hist-findings-card');
  const host = h('div', 'hist-findings-body');
  const counts = statusCounts(history.findings);
  let everyRow = false;
  let status = STATUSES.includes(ctx.params && ctx.params.status) ? ctx.params.status : 'all';
  const paint = () => {
    clear(host);
    const pills = h('div', 'pill-group');
    for (const key of ['all', ...STATUSES]) {
      const on = key === status;
      const b = h('button', 'pill pill-btn' + (on ? ' on' : '') + (counts[key] ? '' : ' empty'));
      b.type = 'button';
      b.dataset.pill = key;
      b.setAttribute('aria-pressed', on ? 'true' : 'false');
      add(b, h('span', null, t(key === 'all' ? 'hist_pill_all' : 'hist_status_' + key)), h('span', 'pill-n', counts[key]));
      b.addEventListener('click', () => {
        status = key;
        const params = Object.assign({}, ctx.params);
        if (key === 'all') delete params.status;
        else params.status = key;
        if (ctx.setParams) ctx.setParams(params);
        paint();
      });
      add(pills, b);
    }
    add(host, pills);
    if (!counts.all) {
      add(host, h('p', 'muted', t('hist_none')));
      return;
    }
    const matching = filterFindings(history.findings, status);
    const drawn = visibleRows(matching, everyRow);
    add(host, findingsTable(ctx, history, drawn, () => {
      status = 'all';
      const params = Object.assign({}, ctx.params);
      delete params.status;
      if (ctx.setParams) ctx.setParams(params);
      paint();
    }));
    if (drawn.length < matching.length) {
      const bar = h('div', 'hist-more');
      add(bar, h('span', 'muted', t('hist_showing', { shown: drawn.length, total: matching.length })));
      const every = h('button', 'btn small', t('hist_show_every', { total: matching.length }));
      every.type = 'button';
      every.addEventListener('click', () => {
        everyRow = true;
        paint();
      });
      add(bar, every);
      add(host, bar);
    }
  };
  paint();
  add(box, host);
  return box;
}

export function renderHistory(ctx) {
  const history = ctx.history;
  add(ctx.el, viewHeader(t('history_title'), t('history_hint')));
  if (!history.runs.length) {
    add(ctx.el, notice('info', t('no_runs_yet'), '', null));
    return;
  }
  for (const note of historyNotes(history)) add(ctx.el, h('p', 'muted hist-note', t(note.key, note)));
  add(ctx.el, severityChart(ctx, history), runsCard(ctx, history), findingsCard(ctx, history));
}
