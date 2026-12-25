// The Alerts view (alert-panel S4): five counters, the ranked "Affects your projects" table, the
// detail of the selected alert, "Am I affected?", the last update and the stale projects. Every
// text from an advisory, a package or a project goes in with textContent; links are built only by
// `officialAnchor` from the server's validated ids (AD-124); nothing is fetched from a remote host.
// The web server has no network role: "Update" only shows the command to run (criterion 37).
// ctx: { el, alerts (GET /api/alerts), api(method, path, body), now?, clipboard? }
import { add, button, card, clear, h, notice } from './dom.js';
import { t } from './i18n.js';
import { viewHeader } from './overview.js';
import { copyText } from './format.js';
import { officialAnchor } from './official-link.js';
import {
  affectedAnswer, alertAge, applyMove, counterCards, directKey, emptyKind, eolFacts, epssText, happenedKey, idText,
  linkLabel, listQuery, moreCount, needsSeen, nextRow, plausibleId, sourceRows, STATE_FILTERS, typeLabelKey,
  UPDATE_COMMAND, updateAge, whoIsHit,
} from './alerts-model.js';

function copyButton(ctx, text, label) {
  const b = button(label, { cls: 'btn small', icon: 'copy' });
  b.addEventListener('click', async () => {
    const ok = await copyText(text, ctx.clipboard || (globalThis.navigator && globalThis.navigator.clipboard));
    b.children[b.children.length - 1].textContent = ok ? t('al_copied') : t('al_copy_failed');
  });
  return b;
}

// A command to run in a terminal: shown, selectable and copyable, never executed by the page.
function commandBox(ctx, command) {
  const box = h('div', 'al-command');
  add(box, h('code', 'al-code', command), copyButton(ctx, command, t('al_copy')));
  return box;
}

function counters(payload) {
  const strip = h('div', 'al-counters');
  strip.setAttribute('role', 'list');
  for (const c of counterCards(payload)) {
    const tile = h('div', 'al-counter al-counter-' + c.id + (c.n ? ' al-has' : ''));
    tile.setAttribute('role', 'listitem');
    add(tile, h('strong', 'al-counter-n', c.n), h('span', 'al-counter-label', t('al_counter_' + c.id)));
    add(strip, tile);
  }
  return strip;
}

function chip(text, cls) {
  return h('span', 'al-chip ' + cls, text);
}

// A known type has its own chip; any other (a news item, a type a newer server adds) is a generic
// chip with the type as text, never as markup.
function typeChip(alert) {
  const key = typeLabelKey(alert.type);
  return key ? chip(t(key), 'al-type-chip al-chip-' + alert.type) : chip(String(alert.type || '?').slice(0, 30), 'al-type-chip al-chip-other');
}

function eolText(alert) {
  const end = eolFacts(alert);
  if (!end || end.days === null) return '';
  return t(end.past ? 'al_eol_past' : 'al_eol_in', { n: end.days });
}

function ageText(ctx, alert) {
  const a = alertAge(alert, ctx.now || new Date());
  return t(a.key, a.values);
}

export function renderAlerts(ctx) {
  const root = ctx.el;
  const filters = { state: 'open', project: '', type: '' };
  const memory = { payload: ctx.alerts, selected: null, confirming: false, projects: new Map(), busy: false, message: '' };
  let seq = 0;
  const refs = { rows: [], detail: null, confirmYes: null, filter: null, selects: {} };

  function remember(payload) {
    for (const a of payload.alerts) memory.projects.set(a.project, a.label || a.project);
  }
  remember(memory.payload);

  function header() {
    const head = viewHeader(t('al_title'), t('al_hint'));
    const side = h('div', 'al-update');
    const age = updateAge(memory.payload.last_update, ctx.now || new Date());
    add(side, h('span', 'muted al-updated', t(age.key, age.values)));
    const toggle = button(t('al_update'), { cls: 'btn', icon: 'refresh' });
    toggle.setAttribute('aria-expanded', 'false');
    const how = h('div', 'al-how');
    how.hidden = true;
    add(how, h('p', 'muted', t('al_update_how')), commandBox(ctx, UPDATE_COMMAND));
    toggle.addEventListener('click', () => {
      how.hidden = !how.hidden;
      toggle.setAttribute('aria-expanded', String(!how.hidden));
    });
    add(side, toggle);
    const wall = button(t('al_wall'), { cls: 'btn', icon: 'activity' });
    wall.title = t('al_wall_hint');
    wall.addEventListener('click', () => { globalThis.location.hash = '#/alerts/wall'; }); // the NOC wall (S7)
    add(side, wall);
    add(head, side, how);
    if (age.key === 'al_update_never') {
      how.hidden = false; // before the first update the command is the next step: show it
      toggle.setAttribute('aria-expanded', 'true');
    }
    return head;
  }

  // A small strip: one chip per source with its last result, item count and age; an error is text.
  function sourcesStrip() {
    const list = sourceRows(memory.payload.last_update, ctx.now || new Date());
    if (!list.length) return null;
    const box = h('div', 'al-sources');
    box.setAttribute('role', 'list');
    box.setAttribute('aria-label', t('al_sources_title'));
    add(box, h('strong', 'al-sources-title', t('al_sources_title')));
    for (const r of list) {
      const item = h('span', 'al-source ' + (r.ok ? 'al-source-ok' : 'al-source-failed'));
      item.setAttribute('role', 'listitem');
      add(item, h('span', 'al-source-id', r.id), h('span', 'al-source-state', t(r.ok ? 'al_source_ok' : 'al_source_failed')),
        h('span', 'muted', t('al_source_items', { n: r.items }) + ' · ' + t(r.age.key, r.age.values)));
      if (!r.ok && r.error) add(item, h('span', 'al-source-error', r.error));
      add(box, item);
    }
    return box;
  }

  // ---- "Am I affected?" ---------------------------------------------------------------------
  function affectedBox() {
    const box = card(t('al_affected_title'), 'al-affected');
    const form = h('form', 'al-form');
    const input = h('input', 'field al-input');
    input.type = 'text';
    input.placeholder = t('al_placeholder');
    input.setAttribute('aria-label', t('al_affected_title'));
    input.maxLength = 120;
    input.autocomplete = 'off';
    const go = button(t('al_check'), { cls: 'btn primary' });
    go.type = 'submit';
    const out = h('div', 'al-result');
    out.setAttribute('role', 'status');
    out.setAttribute('aria-live', 'polite');
    add(form, input, go);
    add(box, form, out);
    form.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      clear(out);
      const id = input.value.trim();
      if (!plausibleId(id)) {
        add(out, h('p', 'al-msg al-msg-bad', t('al_bad_id')));
        return;
      }
      add(out, h('p', 'muted', t('al_checking')));
      try {
        const result = await ctx.api('GET', '/api/alerts/affected?id=' + encodeURIComponent(id));
        clear(out);
        paintAnswer(out, affectedAnswer(result));
      } catch (e) {
        clear(out);
        add(out, h('p', 'al-msg al-msg-bad', e.status === 400 ? t('al_bad_id') : t('load_failed')));
      }
    });
    return box;
  }

  function paintAnswer(out, answer) {
    if (answer.kind === 'unanswered') {
      add(out, h('p', 'al-msg al-msg-warn', t('al_not_answered', { id: answer.id })), commandBox(ctx, UPDATE_COMMAND));
      return;
    }
    if (answer.kind === 'none') {
      add(out, h('p', 'al-msg al-msg-ok', t('al_none_affected', { total: answer.total })));
      return;
    }
    add(out, h('p', 'al-msg', t('al_some_affected', { count: answer.count, total: answer.total, id: answer.id })));
    const list = h('ul', 'al-hit-list');
    for (const r of answer.rows) {
      const li = h('li');
      const fix = r.fixed ? ' · ' + t('al_fix', { version: r.fixed }) : '';
      add(li, h('strong', null, r.label || r.project), h('span', null,
        ' ' + r.name + ' ' + r.version + ' · ' + t(r.scope === 'd' ? 'al_scope_development' : 'al_scope_production')
        + ' · ' + t(directKey(r.direct === 'd' ? true : r.direct === 't' ? false : null)) + fix));
      add(list, li);
    }
    add(out, list);
  }

  // ---- the filters and the table --------------------------------------------------------------
  function filterBar() {
    const bar = h('div', 'al-filters');
    const state = h('select', 'al-select');
    state.setAttribute('aria-label', t('al_filter_state'));
    for (const s of STATE_FILTERS) {
      const o = h('option', null, t('al_state_' + s));
      o.value = s;
      o.selected = s === filters.state;
      add(state, o);
    }
    refs.selects.state = state;
    state.addEventListener('change', () => {
      filters.state = state.value;
      refs.filter = 'state';
      reload();
    });
    const project = h('select', 'al-select');
    project.setAttribute('aria-label', t('al_filter_project'));
    const all = h('option', null, t('al_project_all'));
    all.value = '';
    add(project, all);
    for (const [key, label] of Array.from(memory.projects).sort((a, b) => a[1].localeCompare(b[1]))) {
      const o = h('option', null, label);
      o.value = key;
      o.selected = key === filters.project;
      add(project, o);
    }
    refs.selects.project = project;
    project.addEventListener('change', () => {
      filters.project = project.value;
      refs.filter = 'project';
      reload();
    });
    add(bar, state, project);
    return bar;
  }

  function row(alert, index) {
    const tr = h('tr', 'al-row al-type-' + (typeLabelKey(alert.type) ? alert.type : 'other') + (memory.selected === alert.id ? ' al-selected' : '') + (alert.state === 'new' ? ' al-new' : ''));
    tr.tabIndex = 0;
    tr.dataset.id = alert.id;
    tr.setAttribute('aria-selected', String(memory.selected === alert.id));
    const open = () => select(alert.id);
    tr.addEventListener('click', open);
    tr.addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter' || ev.key === ' ') {
        ev.preventDefault();
        open();
        return;
      }
      const to = nextRow(memory.payload.alerts.length, index, ev.key);
      if (to !== null) {
        ev.preventDefault();
        if (refs.rows[to]) refs.rows[to].focus();
      }
    });
    add(tr, add(h('td'), typeChip(alert)));
    add(tr, h('td', 'al-id', idText(alert)));
    add(tr, h('td', 'al-pkg', alert.name + ' ' + alert.version
      + (alert.scope === 'development' ? ' (' + t('al_dev_short') + ')' : '')));
    add(tr, h('td', 'al-proj', alert.label || alert.project));
    add(tr, h('td', 'muted al-when', ageText(ctx, alert)));
    add(tr, h('td', 'al-fix', alert.fixed ? t('al_fix', { version: alert.fixed }) : (eolText(alert) || epssText(alert.epss) || '')));
    if (alert.state !== 'new') add(tr, h('td', 'al-state', t('al_state_' + alert.state)));
    else add(tr, add(h('td', 'al-state'), chip(t('al_state_new'), 'al-chip-new')));
    return tr;
  }

  function table() {
    const box = card(t('al_table_title'), 'al-table-card');
    add(box, filterBar());
    const kind = emptyKind(memory.payload, filters);
    if (kind !== 'none') {
      add(box, emptyState(kind));
      return box;
    }
    const tbl = h('table', 'diff al-table');
    const head = h('tr');
    for (const label of [t('al_col_type'), t('al_col_advisory'), t('al_col_package'), t('al_col_project'), t('al_col_when'), t('al_col_fix'), t('al_col_state')]) {
      const th = h('th', null, label);
      th.scope = 'col';
      add(head, th);
    }
    add(tbl, add(h('thead'), head));
    const body = h('tbody');
    memory.payload.alerts.forEach((a, i) => {
      const tr = row(a, i);
      refs.rows[i] = tr;
      add(body, tr);
    });
    add(tbl, body);
    add(box, add(h('div', 'tablewrap'), tbl));
    const more = moreCount(memory.payload);
    if (more) add(box, h('p', 'muted al-more', t('al_more', { n: more })));
    return box;
  }

  function emptyState(kind) {
    if (kind === 'no_projects') {
      return notice('info', t('al_empty_projects'), t('al_empty_projects_hint'), null);
    }
    if (kind === 'no_match') return notice('info', t('al_empty_match'), '', null);
    const age = updateAge(memory.payload.last_update, ctx.now || new Date());
    const box = notice('info', t('al_empty_alerts'), t(age.key, age.values), null);
    return box;
  }

  // ---- the selected alert ---------------------------------------------------------------------
  function detail() {
    const box = card(t('al_detail_title'), 'al-detail');
    refs.detail = box;
    const alert = memory.payload.alerts.find((a) => a.id === memory.selected);
    if (!alert) {
      add(box, h('p', 'muted', t('al_detail_none')));
      return box;
    }
    add(box, h('h3', 'al-detail-head', idText(alert) + ' · ' + alert.name + ' ' + alert.version));
    if (alert.summary) add(box, h('p', 'al-summary', alert.summary));
    add(box, h('h4', 'al-sub', t('al_what')));
    add(box, h('p', null, t(happenedKey(alert), { severity: alert.severity })));
    const facts = h('dl', 'al-facts');
    const fact = (k, v) => add(facts, h('dt', null, k), h('dd', null, v));
    fact(t('al_col_package'), alert.ecosystem + ' · ' + alert.name + ' ' + alert.version);
    fact(t('al_severity'), alert.severity);
    const end = eolFacts(alert);
    if (end) {
      fact(t('al_eol_date'), end.date);
      if (end.days !== null) fact(t('al_eol_days'), eolText(alert));
    }
    if (alert.fixed) fact(t('al_fixed_in'), alert.fixed);
    if (alert.floating) fact(t('al_floating'), t('al_floating_hint'));
    if (alert.kev_added) fact(t('al_kev_added'), alert.kev_added);
    const epss = epssText(alert.epss);
    if (epss) fact('EPSS', epss);
    add(box, facts);
    add(box, h('h4', 'al-sub', t('al_who')));
    const who = h('ul', 'al-hit-list');
    for (const w of whoIsHit(memory.payload.alerts, alert)) {
      const li = h('li');
      add(li, h('strong', null, w.label || w.project), h('span', null,
        ' ' + t(w.scope === 'development' ? 'al_scope_development' : 'al_scope_production') + ' · ' + t(directKey(w.direct))));
      add(who, li);
    }
    add(box, who);
    add(box, h('h4', 'al-sub', t('al_todo')));
    add(box, h('p', null, end ? t('al_todo_eol') : alert.fixed ? t('al_todo_upgrade', { version: alert.fixed }) : t('al_todo_no_fix')));
    const stale = memory.payload.stale.find((s) => s.key === alert.project);
    add(box, commandBox(ctx, stale ? stale.command : 'assay scan <' + t('al_project_path') + '>'));
    const links = h('p', 'al-links');
    for (const link of alert.links) {
      const a = officialAnchor(link, 'al-link');
      if (!a) continue;
      const name = linkLabel(link);
      a.textContent = t(name.key); // the site, not the bare id (NVD and CVE.org differ)
      a.setAttribute('aria-label', t(name.key) + ' ' + name.id);
      add(links, a, document.createTextNode(' '));
    }
    if (links.firstChild) add(box, h('h4', 'al-sub', t('al_links')), links);
    add(box, dismissRow(alert));
    return box;
  }

  function dismissRow(alert) {
    const row = h('div', 'al-actions');
    if (alert.state === 'dismissed' || alert.state === 'resolved') {
      add(row, h('span', 'muted', t('al_state_' + alert.state)));
      return row;
    }
    if (!memory.confirming) {
      const b = button(t('al_dismiss'), { cls: 'btn', icon: 'x' });
      b.addEventListener('click', () => {
        memory.confirming = true;
        paint();
        if (refs.confirmYes) refs.confirmYes.focus();
      });
      add(row, b);
      return row;
    }
    row.setAttribute('role', 'alertdialog');
    row.setAttribute('aria-label', t('al_dismiss_confirm', { advisory: idText(alert) }));
    add(row, h('span', 'al-confirm-text', t('al_dismiss_confirm', { advisory: idText(alert) })));
    const yes = button(t('al_dismiss_yes'), { cls: 'btn primary' });
    refs.confirmYes = yes;
    yes.addEventListener('click', () => dismiss(alert));
    const no = button(t('al_cancel'), { cls: 'btn' });
    no.addEventListener('click', () => {
      memory.confirming = false;
      paint();
    });
    add(row, yes, no);
    return row;
  }

  function stale() {
    const list = memory.payload.stale;
    if (!list.length) return null;
    const box = card(t('al_stale_title'), 'al-stale');
    add(box, h('p', 'muted', t('al_stale_hint')));
    const ul = h('ul', 'al-stale-list');
    for (const s of list) {
      const li = h('li');
      add(li, h('strong', null, s.label || s.key), h('span', 'muted', ' ' + t('al_stale_days', { n: s.days })), commandBox(ctx, s.command));
      add(ul, li);
    }
    add(box, ul);
    return box;
  }

  // ---- actions --------------------------------------------------------------------------------
  async function select(id) {
    memory.selected = id;
    memory.confirming = false;
    const alert = memory.payload.alerts.find((a) => a.id === id);
    if (needsSeen(alert)) {
      try {
        await ctx.api('POST', '/api/alerts/' + encodeURIComponent(id) + '/state', { state: 'seen' });
        memory.payload = applyMove(memory.payload, alert, 'seen');
        alert.state = 'seen';
      } catch (e) {
        memory.message = t('al_state_failed');
      }
    }
    paint();
    const at = memory.payload.alerts.findIndex((a) => a.id === id);
    if (refs.rows[at]) refs.rows[at].focus();
    if (refs.detail && typeof refs.detail.scrollIntoView === 'function') refs.detail.scrollIntoView({ block: 'nearest' });
  }

  async function dismiss(alert) {
    try {
      await ctx.api('POST', '/api/alerts/' + encodeURIComponent(alert.id) + '/state', { state: 'dismissed' });
      memory.payload = applyMove(memory.payload, alert, 'dismissed');
      if (filters.state === 'dismissed' || filters.state === 'all') alert.state = 'dismissed';
      else memory.payload.alerts = memory.payload.alerts.filter((a) => a.id !== alert.id);
      memory.selected = null;
      memory.message = '';
    } catch (e) {
      memory.message = t('al_state_failed');
    }
    memory.confirming = false;
    paint();
  }

  async function reload() {
    const mine = ++seq;
    try {
      const payload = await ctx.api('GET', '/api/alerts' + listQuery(filters));
      if (mine !== seq) return;
      memory.payload = payload;
      remember(payload);
      if (!payload.alerts.some((a) => a.id === memory.selected)) memory.selected = null;
      memory.message = '';
    } catch (e) {
      if (mine !== seq) return;
      memory.message = t('load_failed');
    }
    paint();
  }

  function paint() {
    refs.rows = [];
    refs.confirmYes = null;
    clear(root);
    add(root, header());
    const sources = sourcesStrip();
    if (sources) add(root, sources);
    if (memory.message) add(root, h('p', 'al-msg al-msg-bad', memory.message));
    add(root, counters(memory.payload), affectedBox());
    const grid = h('div', 'al-grid');
    add(grid, table(), detail());
    add(root, grid, stale());
    if (refs.filter && refs.selects[refs.filter]) refs.selects[refs.filter].focus();
    refs.filter = null;
  }

  paint();
}
