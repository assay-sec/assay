// SVG charts of the Overview (web-redesign door 2). Drawn with createElementNS for a closed list of
// elements, text only through textContent, colours only through classes that point at the tokens
// (never a style or href attribute). The positions come from chart-geometry.js.
import { add, clear, h } from './dom.js';
import { t } from './i18n.js';
import {
  layoutChart, markerShape, nearestRun, runLabels, stepRun, summaryFacts, yMaxFor,
} from './chart-geometry.js';

export const CHART_NAMESPACE = 'http://www.w3.org/2000/svg';
const ALLOWED = new Set(['svg', 'g', 'path', 'line', 'rect', 'circle', 'text', 'title', 'desc']);
const FORBIDDEN_ATTRS = new Set(['style', 'href', 'xlink:href']);
const HEIGHT = 250;
const LABELS_FROM = 460; // below this width the legend is the only label

export function svgEl(name, attrs, text) {
  if (!ALLOWED.has(name)) throw new Error('element not allowed: ' + name);
  const e = document.createElementNS(CHART_NAMESPACE, name);
  for (const key of Object.keys(attrs || {})) {
    if (FORBIDDEN_ATTRS.has(key) || key.startsWith('on')) throw new Error('attribute not allowed: ' + key);
    e.setAttribute(key, String(attrs[key]));
  }
  if (text !== undefined && text !== null) e.textContent = String(text);
  return e;
}

function headerCell(text, scope) {
  const cell = h('th', null, text);
  cell.scope = scope;
  return cell;
}

// The same series as a table, one row per run and one column per series (criterion 32).
export function chartTable(cfg, labels = runLabels(cfg.runs)) {
  const table = h('table', 'chart-table');
  const cap = h('caption', 'sr-only', cfg.title);
  const row = h('tr');
  add(row, headerCell(t('chart_run'), 'col'));
  for (const name of cfg.names) add(row, headerCell(cfg.label(name), 'col'));
  add(table, cap, add(h('thead'), row));
  const tb = h('tbody');
  cfg.runs.forEach((r, i) => {
    const tr = h('tr');
    add(tr, headerCell(labels[i] + (r.commit ? ' · ' + r.commit : ''), 'row'));
    for (const name of cfg.names) add(tr, h('td', null, (r[cfg.field] && r[cfg.field][name]) || 0));
    add(tb, tr);
  });
  add(table, tb);
  return table;
}

let seq = 0;

// cfg: { title, kind: 'area' | 'line', names, label(name), cls(name), field, runs, markers }
export function renderChart(host, cfg) {
  seq += 1;
  const uid = 'chart-' + seq;
  const hidden = new Set();
  const state = { table: false, active: -1, width: 0 };
  const labels = runLabels(cfg.runs);
  const card = h('section', 'card chart-card');
  const head = h('div', 'chart-head');
  const toggle = h('button', 'btn small');
  toggle.type = 'button';
  add(head, h('h3', 'card-title', cfg.title), toggle);
  const body = h('div', 'chart-body');
  const legend = h('div', 'legend');
  legend.setAttribute('role', 'group');
  legend.setAttribute('aria-label', cfg.title);
  const live = h('div', 'sr-only');
  live.setAttribute('role', 'status');
  add(card, head, body, legend, live);
  add(host, card);

  // the run the page is on: the legend counts and the marker follow it, not the newest run
  const openedIndex = () => (cfg.openedId ? cfg.runs.findIndex((r) => r.id === cfg.openedId) : -1);
  const all = () => cfg.names.map((name) => ({
    name, values: cfg.runs.map((r) => (r[cfg.field] && r[cfg.field][name]) || 0),
  }));
  const visible = () => all().filter((s) => !hidden.has(s.name));

  function pointText(index) {
    const r = cfg.runs[index];
    const head1 = labels[index] + (r.commit ? ' · ' + r.commit : '');
    const rows = visible().map((s) => [s.name, s.values[index]]);
    return { head: head1, rows };
  }

  function showPoint(g, layout, index) {
    clear(g);
    state.active = index;
    if (index < 0) {
      live.textContent = '';
      return;
    }
    const { head: title, rows } = pointText(index);
    const x = layout.xTicksAll[index];
    add(g, svgEl('line', { class: 'cursor', x1: x, x2: x, y1: layout.plot.y, y2: layout.floor }));
    const shown = layout.points.filter((p) => p.run === index);
    for (const p of shown) {
      add(g, svgEl('circle', { class: 'cursor-dot ' + cfg.cls(p.name), cx: p.x, cy: p.y, r: 4 }));
    }
    const box = svgEl('g', { class: 'tip' });
    const bg = svgEl('rect', { class: 'tip-bg', rx: 6, ry: 6 });
    add(box, bg);
    const lines = [svgEl('text', { class: 'tip-head', x: 10, y: 18 }, title)];
    rows.forEach(([name, value], i) => {
      add(box, svgEl('circle', { class: 'tip-dot ' + cfg.cls(name), cx: 15, cy: 34 + i * 16, r: 4 }));
      lines.push(svgEl('text', { class: 'tip-row', x: 26, y: 38 + i * 16 }, cfg.label(name) + '  ' + value));
    });
    for (const l of lines) add(box, l);
    add(g, box);
    const w = Math.max(...lines.map((l) => l.getComputedTextLength ? l.getComputedTextLength() : 90)) + 36;
    const hh = 28 + rows.length * 16 + 6;
    bg.setAttribute('width', Math.ceil(w));
    bg.setAttribute('height', hh);
    const left = x + 14 + w > layout.plot.x + layout.plot.w + 8 ? x - 14 - w : x + 14;
    const topY = Math.max(layout.plot.y, Math.min(layout.floor - hh, layout.plot.y + 4));
    box.setAttribute('transform', `translate(${Math.round(left)} ${Math.round(topY)})`);
    live.textContent = title + ': ' + rows.map(([n, v]) => cfg.label(n) + ' ' + v).join(', ');
  }

  function drawSvg() {
    const width = Math.max(280, Math.floor(body.clientWidth || 640));
    state.width = width;
    const series = visible();
    const withLabels = width >= LABELS_FROM;
    const build = (right) => layoutChart({
      width, height: HEIGHT, series, kind: cfg.kind, yMax: yMaxFor(series, cfg.kind), margin: { right },
    });
    let layout = build(withLabels ? 128 : 16);
    // no end label survives when line ends collide: take the room back, the legend names the series
    if (withLabels && !layout.labels.length) layout = build(16);
    const drawLabels = withLabels && layout.labels.length > 0;
    layout.xTicksAll = Array.from({ length: cfg.runs.length }, (_, i) => {
      const p = layout.points.find((q) => q.run === i);
      return p ? p.x : layout.plot.x + layout.plot.w / 2;
    });
    const facts = summaryFacts(all());
    const desc = facts
      ? t('chart_desc', { title: cfg.title, n: cfg.runs.length, from: facts.from, to: facts.to, name: cfg.label(facts.name) })
      : t('chart_desc_none', { title: cfg.title, n: cfg.runs.length });
    const root = svgEl('svg', {
      class: 'chart', viewBox: `0 0 ${width} ${HEIGHT}`, width, height: HEIGHT, role: 'img',
      tabindex: 0, 'aria-labelledby': uid + '-t ' + uid + '-d',
    });
    add(root, svgEl('title', { id: uid + '-t' }, cfg.title), svgEl('desc', { id: uid + '-d' }, desc));
    const grid = svgEl('g', { class: 'grid' });
    for (const tick of layout.yTicks) {
      add(grid, svgEl('line', {
        class: tick.value === 0 ? 'axis' : 'gridline', x1: layout.plot.x, x2: layout.plot.x + layout.plot.w, y1: tick.y, y2: tick.y,
      }), svgEl('text', { class: 'tick-label', x: layout.plot.x - 8, y: tick.y + 4, 'text-anchor': 'end' }, tick.value));
    }
    for (const tick of layout.xTicks) {
      const anchor = tick.index === 0 ? 'start' : tick.index === cfg.runs.length - 1 ? 'end' : 'middle';
      add(grid, svgEl('text', { class: 'tick-label', x: tick.x, y: layout.floor + 18, 'text-anchor': anchor }, labels[tick.index]));
    }
    add(root, grid);
    const marks = svgEl('g', { class: 'series-layer' });
    for (const path of layout.paths) {
      const order = cfg.names.indexOf(path.name);
      add(marks, svgEl('path', {
        class: 'series ' + cfg.kind + ' ' + cfg.cls(path.name) + (cfg.kind === 'line' ? ' dash-' + (order % 4) : ''), d: path.d,
      }));
    }
    if (cfg.markers || cfg.runs.length === 1) {
      for (const p of layout.points) {
        const [tag, attrs] = markerShape(cfg.names.indexOf(p.name), p.x, p.y, cfg.runs.length > 20 ? 2.5 : 3.5);
        const shape = attrs['data-shape'] ? ' shape-' + attrs['data-shape'] : '';
        add(marks, svgEl(tag, Object.assign({}, attrs, { class: 'marker ' + cfg.cls(p.name) + shape })));
      }
    }
    add(root, marks);
    const open = openedIndex();
    if (open >= 0 && cfg.runs.length > 1) {
      const x = layout.xTicksAll[open];
      if (open < cfg.runs.length - 1) { // runs newer than the opened one are faded
        add(root, svgEl('rect', {
          class: 'newer-zone', x, y: layout.plot.y, width: layout.plot.x + layout.plot.w - x, height: layout.plot.h,
        }));
      }
      const right = x > layout.plot.x + layout.plot.w - 90;
      add(root, svgEl('line', { class: 'opened-line', x1: x, x2: x, y1: layout.plot.y - 4, y2: layout.floor }),
        svgEl('text', {
          class: 'opened-label', x: right ? x - 5 : x + 5, y: layout.plot.y + 8, 'text-anchor': right ? 'end' : 'start',
        }, t('chart_opened')));
    }
    if (drawLabels) {
      const names = svgEl('g', { class: 'direct-labels' });
      for (const l of layout.labels) {
        add(names, svgEl('circle', { class: 'tip-dot ' + cfg.cls(l.name), cx: layout.plot.x + layout.plot.w + 12, cy: l.y, r: 4 }),
          svgEl('text', { class: 'direct-label', x: layout.plot.x + layout.plot.w + 22, y: l.y + 4 }, cfg.label(l.name)));
      }
      add(root, names);
    }
    const cursor = svgEl('g', { class: 'cursor-layer' });
    const hit = svgEl('rect', { class: 'hit', x: layout.plot.x, y: layout.plot.y, width: layout.plot.w, height: layout.plot.h });
    add(root, hit, cursor);
    hit.addEventListener('pointermove', (ev) => {
      const box = root.getBoundingClientRect();
      const x = ((ev.clientX - box.left) / box.width) * width;
      showPoint(cursor, layout, nearestRun(cfg.runs.length, layout.plot, x));
    });
    hit.addEventListener('pointerleave', () => showPoint(cursor, layout, -1));
    root.addEventListener('focus', () => {
      if (state.active < 0) showPoint(cursor, layout, cfg.runs.length - 1);
    });
    root.addEventListener('blur', () => showPoint(cursor, layout, -1));
    root.addEventListener('keydown', (ev) => {
      if (ev.key === 'Escape') {
        showPoint(cursor, layout, -1);
        ev.stopPropagation();
      } else if (['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(ev.key)) {
        ev.preventDefault();
        showPoint(cursor, layout, stepRun(state.active, cfg.runs.length, ev.key));
      }
    });
    clear(body);
    add(body, root);
  }

  function drawTable() {
    clear(body);
    add(body, add(h('div', 'tablewrap'), chartTable(cfg, labels)));
  }

  function drawLegend() {
    clear(legend);
    const open = openedIndex();
    const last = cfg.runs[open >= 0 ? open : cfg.runs.length - 1];
    cfg.names.forEach((name, i) => {
      const b = h('button', 'legend-item');
      b.type = 'button';
      b.setAttribute('aria-pressed', hidden.has(name) ? 'false' : 'true');
      const sw = svgEl('svg', { class: 'swatch ' + cfg.cls(name), width: 14, height: 14, viewBox: '0 0 14 14', 'aria-hidden': 'true' });
      const [tag, attrs] = markerShape(cfg.kind === 'line' ? i : 0, 7, 7, 4.5);
      const cross = attrs['data-shape'] ? { class: 'shape-' + attrs['data-shape'] } : {};
      add(sw, svgEl(cfg.kind === 'line' ? tag : 'rect', cfg.kind === 'line' ? Object.assign({}, attrs, cross) : { x: 2, y: 2, width: 10, height: 10, rx: 2 }));
      add(b, sw, h('span', 'legend-name', cfg.label(name)),
        h('span', 'legend-value', (last[cfg.field] && last[cfg.field][name]) || 0));
      b.addEventListener('click', () => {
        if (hidden.has(name)) hidden.delete(name);
        else if (hidden.size < cfg.names.length - 1) hidden.add(name);
        else return;
        drawLegend();
        draw();
      });
      add(legend, b);
    });
  }

  function draw() {
    toggle.textContent = state.table ? t('chart_view_chart') : t('chart_view_table');
    toggle.setAttribute('aria-pressed', state.table ? 'true' : 'false');
    if (state.table) drawTable();
    else drawSvg();
  }

  toggle.addEventListener('click', () => {
    state.table = !state.table;
    draw();
  });
  drawLegend();
  draw();
  if (typeof ResizeObserver === 'function') {
    new ResizeObserver(() => {
      const width = Math.floor(body.clientWidth);
      if (!state.table && width > 0 && Math.abs(width - state.width) > 4) drawSvg();
    }).observe(body);
  }
  return card;
}
