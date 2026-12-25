// The virtualized findings table (web-redesign S3, criteria 38, 41, 43, 44, 46, 50). One row is a
// 36 px line (a 72 px card at 390 px); a list of more than 100 rows renders only the visible ones
// plus a spare of 10 each side, with two SVG spacers that keep the scroll bar honest (no style
// attribute). Rules live in table-model.js; every text goes in with textContent.
import { add, clear, h } from './dom.js';
import { t } from './i18n.js';
import { firstPlusMore, toggleAll, toggleId } from './findings-model.js';
import {
  CARD_HEIGHT, moveActive, reasonLine, ROW_HEIGHT, scrollFor, splitLocation, windowRows,
} from './table-model.js';
import { stateLabel } from './state-label.js';

const NS = 'http://www.w3.org/2000/svg';
// [key, label, sortable]: the checkbox column is drawn apart (enterprise-ui S2, criterion 8)
const COLUMNS = [
  ['severity', 'col_severity', true], ['title', 'col_title', true], ['kind', 'col_kind', false],
  ['location', 'col_location', true], ['tool', 'col_tools', true], ['cwe', 'col_cwe', false],
  ['attack', 'col_attack', false], ['state', 'col_state', true], ['seen', 'col_first_seen', false],
];

function spacer() {
  const s = document.createElementNS(NS, 'svg');
  s.setAttribute('class', 'tbl-spacer');
  s.setAttribute('width', '1');
  s.setAttribute('height', '0');
  s.setAttribute('aria-hidden', 'true');
  return s;
}

// ctx: { go, ask(chip) }; opts: { onSort(column, dir), kindName(kind), onOpen(row), onSelect(Set) }.
export function createTable(ctx, opts) {
  const el = h('div', 'tbl');
  const scroller = h('div', 'tbl-scroll');
  scroller.tabIndex = 0;
  scroller.setAttribute('role', 'grid');
  scroller.setAttribute('aria-label', t('tbl_label'));
  const head = h('div', 'tbl-head');
  head.setAttribute('role', 'row');
  const top = spacer();
  const body = h('div', 'tbl-body');
  const bottom = spacer();
  add(scroller, head, top, body, bottom);
  add(el, scroller);
  const media = window.matchMedia('(max-width: 700px)');
  const model = { rows: [], sort: 'severity', dir: 'asc', active: null, frame: 0, selected: new Set() };
  const rowHeight = () => (media.matches ? CARD_HEIGHT : ROW_HEIGHT);

  function select(next) {
    model.selected = next;
    if (opts.onSelect) opts.onSelect(next);
    paint();
  }

  function checkbox(label, checked, onChange) {
    const box = h('input', 'row-check');
    box.type = 'checkbox';
    box.checked = checked;
    box.setAttribute('aria-label', label);
    box.addEventListener('click', (ev) => ev.stopPropagation());
    box.addEventListener('change', onChange);
    return box;
  }

  function buildHead() {
    clear(head);
    const all = h('div', 'tbl-cell col-check');
    all.setAttribute('role', 'columnheader');
    const ids = model.rows.map((r) => r.id);
    const full = ids.length > 0 && ids.every((id) => model.selected.has(id));
    const master = checkbox(t('select_all'), full, () => select(toggleAll(model.selected, ids)));
    master.indeterminate = !full && ids.some((id) => model.selected.has(id));
    add(all, master);
    add(head, all);
    for (const [key, label, sortable] of COLUMNS) {
      const cell = h('div', 'tbl-cell col-' + key);
      cell.setAttribute('role', 'columnheader');
      if (sortable) {
        const b = h('button', 'sort-btn', t(label));
        b.type = 'button';
        b.addEventListener('click', () => {
          const dir = model.sort === key && model.dir === 'asc' ? 'desc' : 'asc';
          opts.onSort(key, dir);
        });
        add(cell, b);
        cell.setAttribute('aria-sort', model.sort === key ? (model.dir === 'asc' ? 'ascending' : 'descending') : 'none');
      } else {
        add(cell, h('span', null, t(label)));
      }
      add(head, cell);
    }
    add(head, h('div', 'tbl-cell col-ask'));
  }

  function rowEl(r, index) {
    const row = h('div', 'tbl-row sev-' + r.severity + (r.state === 'rejected' ? ' is-rejected' : ''));
    row.setAttribute('role', 'row');
    row.setAttribute('aria-rowindex', String(index + 2));
    row.setAttribute('aria-selected', r.id === model.active ? 'true' : 'false');
    row.id = 'row-' + r.id;
    row.dataset.id = r.id;
    if (r.id === model.active) row.classList.add('active');
    const check = h('div', 'tbl-cell col-check');
    check.setAttribute('role', 'gridcell');
    add(check, checkbox(t('select_row', { title: r.title }), model.selected.has(r.id),
      () => select(toggleId(model.selected, r.id))));
    const dot = h('div', 'tbl-cell col-severity');
    dot.setAttribute('role', 'gridcell');
    add(dot, h('span', 'sev-pill', t('severity_' + r.severity)));
    const title = h('div', 'tbl-cell col-title');
    title.setAttribute('role', 'gridcell');
    add(title, h('span', 'cell-text', r.title));
    if (r.note) {
      const badge = h('span', 'note-badge', t('note_badge', { status: t('status_' + r.note.status) }));
      badge.title = r.note.text || '';
      add(title, badge);
    }
    if (r.noise && r.noise.label && r.noise.label.label === 'real') {
      add(title, h('span', 'noise-badge marked', t('noise_badge_real')));
    } else if (r.noise && r.noise.hint === 'likely_noise') {
      const badge = h('span', 'noise-badge', t('noise_badge'));
      badge.title = reasonLine(r);
      add(title, badge);
    }
    if (r.suppression && r.suppression.state === 'expired') {
      add(title, h('span', 'sup-badge sup-expired', t('sup_expired_tag')));
    } else if (r.suppression) {
      const tag = h('span', 'sup-badge', t('sup_badge'));
      tag.title = r.suppression.reason || '';
      add(title, tag);
    }
    const where = h('div', 'tbl-cell col-location');
    const [dir, name] = splitLocation(r.where);
    if (dir) add(where, h('span', 'loc-dir', dir));
    add(where, h('span', 'loc-name' + (dir ? '' : ' alone'), name));
    where.title = r.where; // the whole value, as the cell may show only its end
    where.setAttribute('role', 'gridcell');
    const kind = h('div', 'tbl-cell col-kind', opts.kindName(r.kind));
    kind.setAttribute('role', 'gridcell');
    const tool = h('div', 'tbl-cell col-tool', r.tool);
    tool.setAttribute('role', 'gridcell');
    const cwe = h('div', 'tbl-cell col-cwe mono', firstPlusMore(r.cwe));
    cwe.setAttribute('role', 'gridcell');
    const attack = h('div', 'tbl-cell col-attack mono', firstPlusMore(r.attack));
    attack.setAttribute('role', 'gridcell');
    const state = h('div', 'tbl-cell col-state');
    state.setAttribute('role', 'gridcell');
    add(state, h('span', 'state-chip state-' + r.state, stateLabel(r.state)));
    const seen = h('div', 'tbl-cell col-seen mono', r.firstSeen || '\u2014');
    seen.setAttribute('role', 'gridcell');
    const ask = h('div', 'tbl-cell col-ask');
    ask.setAttribute('role', 'gridcell');
    const b = h('button', 'ask', '💬');
    b.type = 'button';
    b.title = t('ask_finding');
    b.setAttribute('aria-label', t('ask_finding'));
    b.addEventListener('click', (ev) => {
      ev.stopPropagation();
      ctx.ask({ kind: 'finding', id: r.id, title: r.title, severity: r.severity, fkind: r.kind });
    });
    add(ask, b);
    add(row, check, dot, title, kind, where, tool, cwe, attack, state, seen, ask);
    row.addEventListener('click', () => {
      model.active = r.id;
      if (opts.onOpen) {
        opts.onOpen(r);
        paint();
      } else {
        ctx.go('finding', { id: r.id });
      }
    });
    return row;
  }

  let lastPaint = null;

  function paint(force = false) {
    model.frame = 0;
    const height = rowHeight();
    const viewport = Math.max(height, scroller.clientHeight - head.offsetHeight);
    const win = windowRows({ total: model.rows.length, scrollTop: scroller.scrollTop, viewport, rowHeight: height });
    const selSize = model.selected ? model.selected.size : 0;
    if (
      !force &&
      lastPaint &&
      lastPaint.rows === model.rows &&
      lastPaint.start === win.start &&
      lastPaint.end === win.end &&
      lastPaint.active === model.active &&
      lastPaint.selSize === selSize
    ) {
      return;
    }
    lastPaint = { rows: model.rows, start: win.start, end: win.end, active: model.active, selSize };
    top.setAttribute('height', String(win.before));
    bottom.setAttribute('height', String(win.after));
    clear(body);
    for (let i = win.start; i < win.end; i += 1) add(body, rowEl(model.rows[i], i));
    scroller.setAttribute('aria-rowcount', String(model.rows.length + 1));
    if (model.active) scroller.setAttribute('aria-activedescendant', 'row-' + model.active);
    else scroller.removeAttribute('aria-activedescendant');
  }

  function schedule() {
    if (!model.frame) model.frame = requestAnimationFrame(paint);
  }

  function indexOfActive() {
    return model.rows.findIndex((r) => r.id === model.active);
  }

  function move(action) {
    const next = moveActive(indexOfActive(), model.rows.length, action);
    if (next < 0) return;
    model.active = model.rows[next].id;
    const height = rowHeight();
    const viewport = scroller.clientHeight - head.offsetHeight;
    scroller.scrollTop = scrollFor(next, scroller.scrollTop, viewport, height);
    paint();
  }

  function openActive() {
    const i = indexOfActive();
    if (i >= 0) ctx.go('finding', { id: model.rows[i].id });
  }

  scroller.addEventListener('scroll', schedule);
  if (typeof ResizeObserver === 'function') new ResizeObserver(schedule).observe(scroller); // the height follows the window
  scroller.addEventListener('keydown', (ev) => {
    const map = { ArrowDown: 'next', ArrowUp: 'prev' };
    if (map[ev.key]) {
      ev.preventDefault();
      move(map[ev.key]);
    }
  });
  const onRow = (ev) => {
    if (!el.isConnected) {
      document.removeEventListener('assay:row', onRow);
      return;
    }
    const focused = document.activeElement;
    const tag = focused && focused.tagName;
    if (ev.detail === 'open') {
      if (tag === 'BUTTON' || tag === 'A' || tag === 'SELECT') return; // Enter belongs to the control
      openActive();
    } else if (ev.detail === 'next' || ev.detail === 'prev') {
      move(ev.detail);
    }
  };
  document.addEventListener('assay:row', onRow);
  media.addEventListener('change', () => {
    buildHead();
    paint();
  });

  return {
    el,
    scroller,
    setRows(rows, sort, dir) {
      model.rows = rows;
      model.sort = sort;
      model.dir = dir;
      buildHead();
      scroller.scrollTop = 0;
      paint();
    },
    // the same rows in another order: the active finding stays the same one
    resort(rows, sort, dir) {
      model.rows = rows;
      model.sort = sort;
      model.dir = dir;
      buildHead();
      paint();
      const i = indexOfActive();
      if (i >= 0) {
        scroller.scrollTop = scrollFor(i, scroller.scrollTop, scroller.clientHeight - head.offsetHeight, rowHeight());
        paint();
      }
    },
    renderedRows: () => body.children.length,
    activeId: () => model.active,
    setSelected(set) {
      model.selected = set;
      buildHead();
      paint();
    },
    selected: () => model.selected,
    clearActive() {
      model.active = null;
      paint();
    },
    move,
  };
}
