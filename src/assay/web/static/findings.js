// The Findings view and the tabs by kind (web-redesign S3): a dense, sortable, filterable table with
// pills, a search box, saved filters and the keyboard. The rules are table-model.js and
// saved-filters.js; the table is table-view.js. Filters live in the hash (replaceState, so typing
// never re-renders the view). Every text goes in with textContent.
import { add, clear, h, notice } from './dom.js';
import { icon } from './icons.js';
import { t } from './i18n.js';
import { copyText } from './format.js';
import {
  attachExtras, firstSeenIndex, intersectIds, MAX_BULK_ASK, selectedRows, tacticFilterIds, tacticIndex,
  toCsv,
} from './findings-model.js';
import { closePreview, openPreview } from './findings-preview.js';
import { tacticLabel } from './attackmap-model.js';
import { viewHeader } from './overview.js';
import {
  addFilter, loadFilters, pick, removeFilter, writeFilters, MAX_NAME,
} from './saved-filters.js';
import { NAV_ITEMS, runDateLabel } from './shell-model.js';
import { createTable } from './table-view.js';
import {
  changeIds, countBy, filterFindings, formatCount, isCollapsed, noiseCodes, rowsFromReport,
  SEVERITY_ORDER, sortFindings,
} from './table-model.js';
import { stateLabel } from './state-label.js';

const STATES = ['confirmed', 'needs_validation'];
const FILTER_KEYS = ['sev', 'state', 'kind', 'tool', 'tactic', 'q', 'sort', 'dir', 'rejected', 'noise'];

function storage() {
  try {
    return window.localStorage;
  } catch (e) {
    return null;
  }
}

function pill(label, count, pressed, onClick, key) {
  const b = h('button', 'pill pill-btn' + (pressed ? ' on' : ''));
  b.dataset.pill = key;
  b.type = 'button';
  b.setAttribute('aria-pressed', pressed ? 'true' : 'false');
  add(b, h('span', null, label));
  if (count !== null) add(b, h('span', 'pill-n', formatCount(count)));
  b.addEventListener('click', onClick);
  return b;
}

function list(value) {
  return value ? String(value).split(',').filter(Boolean) : [];
}

// ctx: { el, view, data, params, runs, current, change, hooks, go, ask, setParams }
export function renderFindings(ctx) {
  const item = NAV_ITEMS.find((i) => i.id === ctx.view);
  const kinds = item && item.kinds ? item.kinds : null;
  const index = tacticIndex(ctx.attack);
  const scope = attachExtras(rowsFromReport(ctx.data), { index, firstSeen: firstSeenIndex(ctx.history) })
    .filter((r) => !kinds || kinds.includes(r.kind));
  if (ctx.onLeave) ctx.onLeave(closePreview);
  const live = scope.filter((r) => r.state !== 'rejected');
  const rejectedCount = scope.length - live.length;
  const kindName = (k) => t('kind_' + k);
  const title = kinds ? t('tab_title', { name: t(item.label), n: live.length }) : t('findings_title');
  add(ctx.el, viewHeader(title, null));
  if (scope.length === 0) {
    emptyScope(ctx, item, kinds);
    return;
  }

  const p = ctx.params || {};
  const filters = {};
  for (const key of FILTER_KEYS) if (p[key]) filters[key] = p[key];
  const changeIds_ = ctx.change && ctx.change.diff && p.change ? changeIds(ctx.change.diff, p.change)
    : (ctx.technique && p.technique ? ctx.technique.ids : null);
  const saved = { list: loadFilters(storage() || { getItem: () => null }, ctx.view) };

  const bar = h('div', 'filter-bar');
  const search = h('input', 'search-input');
  search.type = 'search';
  search.placeholder = t('tbl_search');
  search.setAttribute('aria-label', t('tbl_search'));
  search.value = filters.q || '';
  const count = h('span', 'tbl-count muted');
  count.setAttribute('aria-live', 'polite');
  const top = h('div', 'filter-top');
  const sortSel = h('select', 'sort-select');
  sortSel.setAttribute('aria-label', t('sort_by'));
  for (const key of ['severity', 'title', 'location', 'tool', 'state']) {
    const o = h('option', null, t('sort_by') + ': ' + t('col_' + key));
    o.value = key;
    add(sortSel, o);
  }
  sortSel.addEventListener('change', () => {
    filters.sort = sortSel.value;
    filters.dir = 'asc';
    apply(true);
  });
  // below 700 px the pills and the saved filters sit behind this button (CSS hides the rest)
  const filtersToggle = h('button', 'btn filters-toggle');
  filtersToggle.type = 'button';
  filtersToggle.setAttribute('aria-expanded', 'false');
  add(top, add(h('div', 'search-wrap'), icon('search', { size: 16 }), search), count, sortSel, filtersToggle);
  const groups = h('div', 'pill-groups');
  const more = h('div', 'pill-groups pill-more');
  let moreOpen = false;
  add(bar, top, groups, more);
  const legend = h('div', 'change-legend');
  const status = h('span', 'saved-status muted');
  status.setAttribute('role', 'status');
  const savedBar = h('div', 'saved-bar');
  add(top, savedBar);
  const actions = h('div', 'list-actions');
  if (ctx.runs) {
    const first = ctx.runs.findIndex((r) => r.id === ctx.current);
    if (first >= 0 && first < ctx.runs.length - 1) {
      const fresh = pill(t('new_since_last'), null, p.change === 'new', () => {
        const next = Object.assign({}, filters, { run: p.run });
        if (p.change !== 'new') next.change = 'new';
        ctx.go(ctx.view, next);
      }, 'new');
      add(actions, fresh);
    }
  }
  const exportBtn = h('button', 'btn small export-btn');
  exportBtn.type = 'button';
  add(exportBtn, icon('download', { size: 14 }), h('span', null, t('export_csv')));
  exportBtn.addEventListener('click', async () => {
    const ok = await copyText(toCsv(rows), window.navigator.clipboard);
    status.textContent = ok ? t('export_copied', { n: rows.length }) : t('export_failed');
  });
  add(actions, exportBtn);
  add(top, actions);
  filtersToggle.addEventListener('click', () => {
    const open = !bar.classList.contains('open');
    bar.classList.toggle('open', open);
    filtersToggle.setAttribute('aria-expanded', open ? 'true' : 'false');
  });
  const bulk = h('div', 'bulk-bar');
  bulk.hidden = true;
  const table = createTable(ctx, {
    kindName,
    onSort: (sort, dir) => { filters.sort = sort; filters.dir = dir; apply(true); },
    onOpen: (row) => openPreview(ctx, row, { onClose: () => table.clearActive() }),
    onSelect: () => drawBulk(),
  });
  ctx.el.classList.add('view-fill'); // the table takes the height that is left (dashboard.js undoes it)
  // the likely-noise group (false-positive-reduction S3): collapsed under a count, one click opens it
  const hasNoise = live.some((r) => r.noise);
  const noiseBar = h('div', 'noise-bar');
  add(ctx.el, bar, legend, noiseBar, bulk, table.el);

  function criteria() {
    const ids = intersectIds(changeIds_, tacticFilterIds(index, filters.tactic));
    return Object.assign({}, filters, { rejected: filters.rejected === '1', ids });
  }

  function toggle(key, value) {
    const values = list(filters[key]);
    const at = values.indexOf(value);
    if (at < 0) values.push(value);
    else values.splice(at, 1);
    if (values.length) filters[key] = values.join(',');
    else delete filters[key];
    apply(false);
  }

  function drawPills() {
    const focused = document.activeElement && document.activeElement.dataset
      ? document.activeElement.dataset.pill : null;
    clear(groups);
    clear(more);
    const main = [
      ['sev', 'filter_severity', SEVERITY_ORDER, (v) => t('severity_' + v), countBy(live, 'severity'), true],
      ['state', 'filter_state', STATES, (v) => stateLabel(v), countBy(live, 'state'), true],
    ];
    const extra = [];
    if (!kinds) {
      const byKind = countBy(live, 'kind');
      extra.push(['kind', 'filter_kind', Object.keys(byKind).sort(), kindName, byKind, false]);
    }
    const byTool = countBy(live, 'tool');
    extra.push(['tool', 'filter_tool', Object.keys(byTool).sort(), (v) => v, byTool, false]);
    const tactics = Object.keys(index.counts);
    if (tactics.length) {
      extra.push(['tactic', 'filter_tactic', tactics, (v) => tacticLabel(v, t), index.counts, false]);
    }
    const group = (spec, host) => {
      const [key, label, values, name, counts, always] = spec;
      const row = h('div', 'pill-group');
      row.setAttribute('role', 'group');
      row.setAttribute('aria-label', t(label));
      add(row, h('span', 'group-label', t(label)));
      const chosen = list(filters[key]);
      for (const v of values) {
        if (!always && !counts[v] && !chosen.includes(v)) continue;
        const b = pill(name(v), counts[v] || 0, chosen.includes(v), () => toggle(key, v), key + ':' + v);
        if (!counts[v]) b.classList.add('empty');
        add(row, b);
      }
      add(host, row);
    };
    main.forEach((spec) => group(spec, groups));
    if (rejectedCount) {
      const row = h('div', 'pill-group');
      add(row, pill(t('show_rejected'), rejectedCount, filters.rejected === '1', () => {
        if (filters.rejected === '1') delete filters.rejected;
        else filters.rejected = '1';
        apply(false);
      }, 'rejected'));
      add(groups, row);
    }
    const active = ['kind', 'tool', 'tactic'].filter((k) => filters[k]).length;
    const open = moreOpen || active > 0;
    const toggleMore = h('button', 'btn small more-btn');
    toggleMore.type = 'button';
    toggleMore.dataset.pill = 'more';
    toggleMore.setAttribute('aria-expanded', open ? 'true' : 'false');
    add(toggleMore, icon(open ? 'chevron-left' : 'chevron-right', { size: 14 }),
      h('span', null, active ? t('more_filters_n', { n: active }) : t('more_filters')));
    toggleMore.addEventListener('click', () => {
      moreOpen = !open;
      drawPills();
    });
    add(groups, toggleMore);
    more.hidden = !open;
    extra.forEach((spec) => group(spec, more));
    if (focused) {
      const again = Array.from(bar.querySelectorAll('[data-pill]')).find((b) => b.dataset.pill === focused);
      if (again) again.focus();
    }
  }

  function drawSaved() {
    clear(savedBar);
    const pickList = h('select', 'saved-select');
    pickList.setAttribute('aria-label', t('saved_filters'));
    const first = h('option', null, t('saved_pick'));
    first.value = '';
    add(pickList, first);
    for (const f of saved.list) {
      const o = h('option', null, f.name);
      o.value = f.name;
      add(pickList, o);
    }
    const del = h('button', 'btn small', t('delete_filter'));
    del.type = 'button';
    del.hidden = true;
    pickList.addEventListener('change', () => {
      del.hidden = !pickList.value;
      const f = saved.list.find((x) => x.name === pickList.value);
      if (!f) return;
      for (const key of FILTER_KEYS) delete filters[key];
      Object.assign(filters, f.params);
      search.value = filters.q || '';
      apply(false);
    });
    del.addEventListener('click', () => {
      saved.list = removeFilter(saved.list, pickList.value);
      writeFilters(storage() || { setItem() { throw new Error('no storage'); } }, ctx.view, saved.list);
      drawSaved();
    });
    const save = h('button', 'btn small', t('save_filter'));
    save.type = 'button';
    save.addEventListener('click', () => askName());
    const clearBtn = h('button', 'btn small', t('clear_btn'));
    clearBtn.type = 'button';
    clearBtn.addEventListener('click', clearAll);
    add(savedBar, pickList, del, save, clearBtn, status);
  }

  function askName() {
    clear(savedBar);
    const name = h('input');
    name.type = 'text';
    name.maxLength = MAX_NAME;
    name.placeholder = t('save_name_label');
    name.setAttribute('aria-label', t('save_name_label'));
    const ok = h('button', 'btn small primary', t('save_confirm'));
    ok.type = 'button';
    const cancel = h('button', 'btn small', t('save_cancel'));
    cancel.type = 'button';
    const submit = () => {
      const result = addFilter(saved.list, name.value, Object.assign(pick(filters), { q: search.value.trim() }));
      if (!result.ok) {
        status.textContent = t(result.error === 'limit' ? 'saved_limit' : 'saved_need_name');
        add(savedBar, status);
        return;
      }
      saved.list = result.list;
      const wrote = writeFilters(storage() || { setItem() { throw new Error('no storage'); } }, ctx.view, saved.list);
      drawSaved();
      status.textContent = wrote ? t('saved_ok') : t('saved_session_only');
    };
    ok.addEventListener('click', submit);
    cancel.addEventListener('click', () => { status.textContent = ''; drawSaved(); });
    name.addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter') {
        ev.preventDefault();
        submit();
      } else if (ev.key === 'Escape') {
        ev.stopPropagation();
        drawSaved();
      }
    });
    add(savedBar, name, ok, cancel, status);
    name.focus();
  }

  function clearAll() {
    for (const key of FILTER_KEYS) delete filters[key];
    search.value = '';
    status.textContent = '';
    apply(false);
  }

  function drawBulk() {
    clear(bulk);
    const chosen = selectedRows(rows, table.selected());
    bulk.hidden = chosen.length === 0;
    if (!chosen.length) return;
    add(bulk, h('strong', 'bulk-count', t('bulk_selected', { n: chosen.length })));
    const askBtn = h('button', 'btn small', t('bulk_ask'));
    askBtn.type = 'button';
    askBtn.disabled = chosen.length > MAX_BULK_ASK;
    askBtn.title = chosen.length > MAX_BULK_ASK ? t('too_many') : '';
    askBtn.addEventListener('click', () => {
      for (const r of chosen) {
        ctx.ask({ kind: 'finding', id: r.id, title: r.title, severity: r.severity, fkind: r.kind });
      }
    });
    const copyIds = h('button', 'btn small', t('bulk_copy_ids'));
    copyIds.type = 'button';
    copyIds.addEventListener('click', async () => {
      const ok = await copyText(chosen.map((r) => r.id).join('\n'), window.navigator.clipboard);
      status.textContent = ok ? t('copied') : t('copy_manual');
    });
    const clearSel = h('button', 'btn small', t('bulk_clear'));
    clearSel.type = 'button';
    clearSel.addEventListener('click', () => table.setSelected(new Set()));
    add(bulk, askBtn, copyIds, clearSel);
  }

  function drawLegend() {
    clear(legend);
    if (p.technique && ctx.technique) {
      const clearTechnique = h('button', 'btn small', t('change_clear'));
      clearTechnique.type = 'button';
      clearTechnique.addEventListener('click', () => ctx.go(ctx.view, Object.assign({}, filters, { run: p.run })));
      add(legend, h('span', 'pill on', t('attack_filter', { id: p.technique })), clearTechnique);
      return;
    }
    if (!p.change) return;
    const what = t(p.change === 'new' ? 'change_new' : 'change_severity');
    const prev = ctx.change && ctx.change.previous;
    if (!prev) {
      add(legend, h('span', 'pill', t('change_none')));
      return;
    }
    if (ctx.change.error) {
      add(legend, notice('error', t('change_failed'), ctx.change.error, null));
      return;
    }
    const x = h('button', 'btn small', t('change_clear'));
    x.type = 'button';
    x.addEventListener('click', () => ctx.go(ctx.view, Object.assign({}, filters, { run: p.run })));
    add(legend, h('span', 'pill on', t('change_showing', { what, id: runDateLabel(ctx.runs, prev) })), x);
  }

  function writeHash() {
    const params = Object.assign({}, filters);
    if (params.sort === 'severity' && (!params.dir || params.dir === 'asc')) {
      delete params.sort;
      delete params.dir;
    }
    if (p.run) params.run = p.run;
    if (p.change) params.change = p.change;
    if (p.technique) params.technique = p.technique;
    ctx.setParams(params, ctx.view);
  }

  let rows = [];
  function apply(resortOnly) {
    const sort = filters.sort || 'severity';
    const dir = filters.dir || 'asc';
    sortSel.value = sort;
    const matched = sortFindings(filterFindings(scope, criteria()), sort, dir);
    const collapsed = hasNoise ? matched.filter(isCollapsed) : [];
    const open = filters.noise === '1';
    rows = hasNoise ? matched.filter((r) => !isCollapsed(r)).concat(open ? collapsed : []) : matched;
    if (resortOnly) table.resort(rows, sort, dir);
    else table.setRows(rows, sort, dir);
    const total = filters.rejected === '1' ? scope.length : live.length;
    count.textContent = hasNoise
      ? t('noise_count', { m: formatCount(matched.length - collapsed.length), n: formatCount(collapsed.length) })
      : t('tbl_count', { shown: formatCount(rows.length), total: formatCount(total) });
    drawNoiseBar(collapsed, open);
    drawPills();
    const chosen = ['sev', 'state', 'kind', 'tool', 'tactic'].reduce((n, k) => n + list(filters[k]).length, 0)
      + (filters.rejected === '1' ? 1 : 0);
    filtersToggle.textContent = chosen ? t('filters_toggle_n', { n: chosen }) : t('filters_toggle');
    emptyState();
    drawBulk();
    writeHash();
  }

  function drawNoiseBar(collapsed, open) {
    clear(noiseBar);
    noiseBar.hidden = !hasNoise;
    if (!hasNoise) return;
    const toggleNoise = h('button', 'btn noise-toggle');
    toggleNoise.type = 'button';
    toggleNoise.dataset.noise = 'toggle';
    toggleNoise.setAttribute('aria-expanded', open ? 'true' : 'false');
    add(toggleNoise, icon(open ? 'chevron-left' : 'chevron-right', { size: 14 }),
      h('span', null, t('noise_group', { n: formatCount(collapsed.length) })));
    toggleNoise.title = t(open ? 'noise_group_close' : 'noise_group_open', { n: collapsed.length });
    toggleNoise.addEventListener('click', () => {
      if (open) delete filters.noise;
      else filters.noise = '1';
      apply(false);
    });
    add(noiseBar, toggleNoise);
    if (!collapsed.length) {
      add(noiseBar, h('span', 'muted noise-empty', t('noise_empty')));
      return;
    }
    add(noiseBar, h('span', 'muted noise-hint', t('noise_group_hint')));
    const chips = h('div', 'noise-chips');
    for (const [code, n] of noiseCodes(collapsed)) {
      add(chips, h('span', 'pill', t('noise_sig_' + code) + ' ' + formatCount(n)));
    }
    add(noiseBar, chips);
  }

  const empty = h('div', 'tbl-empty');
  add(ctx.el, empty);
  function emptyState() {
    clear(empty);
    table.el.hidden = rows.length === 0;
    if (rows.length) return;
    const clearBtn = h('button', 'btn primary', t('clear_filters'));
    clearBtn.type = 'button';
    clearBtn.addEventListener('click', clearAll);
    add(empty, notice('info', t('none_match'), '', clearBtn));
  }

  search.addEventListener('input', () => {
    if (search.value.trim()) filters.q = search.value.trim();
    else delete filters.q;
    apply(false);
  });
  search.addEventListener('keydown', (ev) => {
    if (ev.key !== 'Escape') return;
    if (search.value) {
      search.value = '';
      delete filters.q;
      apply(false);
    } else {
      search.blur();
    }
    ev.stopPropagation();
  });
  drawSaved();
  drawLegend();
  apply(false);
}

function emptyScope(ctx, item, kinds) {
  if (!kinds) {
    add(ctx.el, notice('info', t('none_in_run'), '', null));
    return;
  }
  const box = notice('info', t('none_kind', { kind: t('noun_' + item.id) }), '', null);
  add(ctx.el, box);
  const lines = h('ul', 'cover-lines');
  for (const c of (ctx.data.coverage || []).filter((x) => kinds.includes(x.kind))) {
    const text = c.reason
      ? t('cover_line_reason', { tool: c.tool, status: t('coverage_' + c.status), reason: c.reason })
      : t('cover_line', { tool: c.tool, status: t('coverage_' + c.status) });
    add(lines, h('li', 'muted', text));
  }
  if (lines.firstChild) add(ctx.el, lines);
}
