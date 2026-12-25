// The Runs view (web-redesign): the runs of the repository, the toolbar of the open run (compare,
// triage, fix guides) and the new scan form, which used to live in the runs column. Every text goes
// in with textContent. ctx: { el, runs, current, api, runTask(path, body), openRun(id), lang }
import { add, button, card, clear, h } from './dom.js';
import { icon } from './icons.js';
import { t } from './i18n.js';
import { viewHeader } from './overview.js';
import { runDateLabel, shortDate } from './shell-model.js';

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];

function runRow(ctx, run) {
  const row = h('div', 'run-row' + (run.id === ctx.current ? ' current' : ''));
  const open = h('button', 'run-main');
  open.type = 'button';
  const gate = h('span', 'gate-chip gate-' + run.gate);
  add(gate, icon(run.gate === 'passed' ? 'check' : 'alert', { size: 12 }), h('span', null, t('gate_' + run.gate)));
  add(open, h('span', 'run-date', shortDate(run.date || run.id)), h('span', 'run-id muted', run.id), gate);
  open.addEventListener('click', () => ctx.openRun(run.id));
  const chips = h('div', 'run-counts');
  for (const sev of SEVERITIES) {
    if (!run.counts[sev]) continue;
    const chip = h('span', 'count-chip sev-' + sev);
    chip.title = t('severity_' + sev);
    add(chip, h('i', 'dot'), h('span', null, run.counts[sev]), h('span', 'sr-only', ' ' + t('severity_' + sev)));
    add(chips, chip);
  }
  if (!chips.firstChild) add(chips, h('span', 'muted', t('no_findings')));
  add(row, open, chips);
  return row;
}

async function compare(ctx, out) {
  clear(out);
  const index = ctx.runs.findIndex((r) => r.id === ctx.current);
  const previous = ctx.runs[index + 1];
  if (!previous) {
    add(out, h('p', 'muted', t('no_previous')));
    return;
  }
  try {
    const d = await ctx.api(
      'GET',
      '/api/runs/' + encodeURIComponent(ctx.current) + '/diff/' + encodeURIComponent(previous.id),
    );
    const box = card(t('compared_with', { base: runDateLabel(ctx.runs, d.base) }));
    add(box, h('p', 'muted', t('diff_summary', {
      entered: d.entered.length, left: d.left.length, changed: d.changed.length,
    })));
    const table = h('table', 'diff');
    const rows = [];
    d.entered.forEach((f) => rows.push([t('diff_entered'), f.severity, f.title, f.where]));
    d.left.forEach((f) => rows.push([t('diff_left'), f.severity, f.title, f.where]));
    d.changed.forEach((f) => rows.push([t('diff_changed'), f.from + ' -> ' + f.to, f.title, f.where]));
    for (const r of rows) {
      const tr = h('tr');
      for (const c of r) add(tr, h('td', null, c));
      add(table, tr);
    }
    add(box, h('div', 'tablewrap'), table);
    add(out, box);
  } catch (e) {
    add(out, h('p', 'error', e.message));
  }
}

function scanForm(ctx) {
  const box = card(t('scan_title'), 'scan-card');
  box.id = 'scan-form';
  const tools = h('input', 'field');
  tools.type = 'text';
  tools.placeholder = t('scan_tools');
  const failOn = h('select', 'field');
  for (const v of ['', 'critical', 'high', 'medium', 'low', 'info', 'never']) {
    const opt = h('option', null, v ? t('scan_fail_on', { level: v }) : t('scan_fail_default'));
    opt.value = v;
    add(failOn, opt);
  }
  const check = (label) => {
    const wrap = h('label', 'check');
    const input = h('input');
    input.type = 'checkbox';
    add(wrap, input, h('span', null, label));
    return [wrap, input];
  };
  const [noVerWrap, noVer] = check(t('scan_no_verification'));
  const [htmlWrap, html] = check(t('scan_html'));
  const lang = h('select', 'field');
  for (const v of ['en', 'pt-BR']) {
    const opt = h('option', null, v);
    opt.value = v;
    add(lang, opt);
  }
  lang.value = ctx.lang;
  const go = button(t('scan_run'), { cls: 'btn primary', icon: 'search' });
  go.addEventListener('click', () => {
    const body = {};
    const names = tools.value.split(',').map((s) => s.trim()).filter(Boolean);
    if (names.length) body.tools = names;
    if (failOn.value) body.fail_on = failOn.value;
    if (noVer.checked) body.no_verification = true;
    if (html.checked) {
      body.html = true;
      body.lang = lang.value;
    }
    ctx.runTask('/api/scans', body);
  });
  add(box, add(h('div', 'form-row'), tools, failOn), add(h('div', 'form-row'), noVerWrap, htmlWrap, lang), go);
  return box;
}

export function renderRuns(ctx) {
  add(ctx.el, viewHeader(t('runs_title'), t('runs_hint')));
  const tools = h('div', 'toolbar');
  const out = h('div', 'compare-out');
  const run = (suffix) => () => {
    if (ctx.current) ctx.runTask('/api/runs/' + encodeURIComponent(ctx.current) + suffix, {});
  };
  add(tools, button(t('compare'), { icon: 'runs', onClick: () => compare(ctx, out) }),
    button(t('triage'), { icon: 'checklist', onClick: run('/triage') }),
    button(t('fix_guides'), { icon: 'book', onClick: run('/fix-guide') }));
  const list = h('div', 'run-list');
  for (const r of ctx.runs) add(list, runRow(ctx, r));
  add(ctx.el, tools, out, add(card(null, 'runs-card'), list), scanForm(ctx));
}
