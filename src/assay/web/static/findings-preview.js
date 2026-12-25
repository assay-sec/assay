// The preview drawer of the findings list (enterprise-ui S2, criterion 9; finding-details S1): a
// 560 px slide-over with the title, severity, location, a short summary (what happened, the fix, why
// it matters), "Full details" (the same drawer at full width with every teaching section) and "Open
// finding". Esc closes it; "Ask the assistant" closes it first so the assistant is on top. The data
// comes from `GET /api/runs/{run}/findings/{id}` and the report group; every text goes in with
// textContent.
import { add, clear, h } from './dom.js';
import { icon } from './icons.js';
import { t } from './i18n.js';
import { firstPlusMore } from './findings-model.js';
import { findGroup } from './finding-model.js';
import { toolsLine } from './overview-model.js';
import { drawerSummary, previewStart, previewStep, teachingSections } from './finding-details-model.js';
import { summaryBlock, teachingBlock } from './finding-details.js';
import { stateLabel } from './state-label.js';

let openDrawer = null;
let layers = previewStart(); // the drawer and assistant state of the open drawer (previewStep)

export function closePreview() {
  if (openDrawer) openDrawer.close();
}

function fact(label, value, mono) {
  const row = h('div', 'pv-fact');
  add(row, h('dt', null, label), h('dd', mono ? 'mono' : null, value));
  return row;
}

// ctx: { api, current, go, ask }; row: a finding row of table-model.js with the extras of
// findings-model.js; opts: { onClose() }.
export function openPreview(ctx, row, opts = {}) {
  closePreview();
  layers = previewStart();
  const before = document.activeElement;
  const drawer = h('aside', 'preview-drawer');
  drawer.setAttribute('role', 'dialog');
  drawer.setAttribute('aria-label', t('preview_label'));
  drawer.tabIndex = -1;
  const head = h('div', 'pv-head');
  add(head, h('span', 'sev-pill sev-' + row.severity, t('severity_' + row.severity)),
    h('span', 'state-pill', stateLabel(row.state)));
  const close = h('button', 'icon-btn pv-close');
  close.type = 'button';
  close.title = t('close');
  close.setAttribute('aria-label', t('close'));
  add(close, icon('x', { size: 18 }));
  add(head, close);
  const body = h('div', 'pv-body');
  add(body, h('h2', 'pv-title', row.title), h('p', 'pv-where mono', row.where));
  const facts = h('dl', 'pv-facts');
  add(facts, fact(t('col_kind'), t('kind_' + row.kind)), fact(t('col_tools'), toolsLine(row)),
    fact('CWE', firstPlusMore(row.cwe), true), fact('ATT&CK', firstPlusMore(row.attack), true),
    fact(t('col_first_seen'), row.firstSeen || '—', true), fact('ID', row.id, true));
  const details = h('section', 'pv-details');
  add(details, h('p', 'muted', t('loading_view')));
  add(body, facts, details);
  const foot = h('div', 'pv-foot');
  const open = h('button', 'btn primary pv-open', t('open_finding'));
  open.type = 'button';
  open.addEventListener('click', () => {
    closePreview();
    ctx.go('finding', { id: row.id });
  });
  const ask = h('button', 'btn pv-ask', t('ask_finding'));
  ask.type = 'button';
  ask.addEventListener('click', () => {
    layers = previewStep(layers, 'ask');
    if (!layers.open) closePreview(); // the assistant must never open under the drawer (finding-details criterion 1)
    ctx.ask({ kind: 'finding', id: row.id, title: row.title, severity: row.severity, fkind: row.kind });
    if (ctx.focusAssistant) ctx.focusAssistant();
  });
  const full = h('button', 'btn pv-full', t('td_full'));
  full.type = 'button';
  full.setAttribute('aria-expanded', 'false');
  add(foot, open, full, ask);
  add(drawer, head, body, foot);

  const onKey = (ev) => {
    if (ev.key !== 'Escape') return;
    ev.stopPropagation();
    layers = previewStep(layers, 'esc');
    if (!layers.open) close_();
  };
  function close_() {
    if (openDrawer !== api) return;
    openDrawer = null;
    document.removeEventListener('keydown', onKey, true);
    drawer.remove();
    if (before && typeof before.focus === 'function' && document.contains(before)) before.focus();
    if (opts.onClose) opts.onClose();
  }
  const api = { close: close_, el: drawer };
  close.addEventListener('click', () => {
    layers = previewStep(layers, 'close');
    close_();
  });
  document.addEventListener('keydown', onKey, true);
  document.body.appendChild(drawer);
  openDrawer = api;
  drawer.focus();

  const base = '/api/runs/' + encodeURIComponent(ctx.current) + '/findings/' + encodeURIComponent(row.id);
  const found = findGroup(ctx.data, row.id);
  const state = { detail: null, fixes: null, tool: null, wide: false, toolAsked: false };
  const sectionCtx = () => ({
    finding: state.detail.finding, group: found && found.group, occ: found && found.occ,
    priority: state.detail.priority, fixes: state.fixes, tool: state.tool,
  });
  function paint() {
    if (openDrawer !== api || !state.detail) return;
    clear(details);
    if (state.wide) add(details, teachingBlock(teachingSections(sectionCtx())));
    else add(details, summaryBlock(drawerSummary(sectionCtx())));
  }
  full.addEventListener('click', () => {
    layers = previewStep(layers, 'full');
    state.wide = layers.wide;
    drawer.classList.toggle('pv-wide', state.wide);
    full.textContent = t(state.wide ? 'td_summary' : 'td_full');
    full.setAttribute('aria-expanded', state.wide ? 'true' : 'false');
    paint();
    if (state.wide && !state.toolAsked) { // the tool's own text (ZAP solution) comes from the evidence route
      state.toolAsked = true;
      Promise.resolve(ctx.api('GET', base + '/evidence')).then((res) => {
        state.tool = (res && res.evidence && res.evidence.tool) || null;
        paint();
      }).catch(() => {});
    }
  });
  Promise.resolve(ctx.api('GET', base)).then((detail) => {
    if (openDrawer !== api) return;
    state.detail = detail;
    paint();
  }).catch(() => {
    if (openDrawer !== api) return;
    clear(details);
    add(details, h('p', 'muted', t('td_load_failed')));
  });
  Promise.resolve(ctx.api('GET', '/api/runs/' + encodeURIComponent(ctx.current) + '/fixes'))
    .then((res) => { state.fixes = (res && res.items) || null; paint(); }).catch(() => {});
  return api;
}
