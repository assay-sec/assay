// Pure geometry of the trend charts (web-redesign door 2). No DOM access here; charts.js puts every
// label into the page with textContent. `layoutChart` turns series into pixel positions: axis
// ticks, one path per series and one point per run and series.
export const CHART_KINDS = ['area', 'line'];
export const MARGIN = { top: 14, right: 16, bottom: 28, left: 40 };
const MAX_X_TICKS = 6;
export const LABEL_GAP = 13; // the height of one end label
export const LABEL_NUDGE = 6; // how far a label may move from its line end

// "Nice" tick values from 0 to `max` (inclusive of the last tick at or below it): steps of 1, 2 or 5
// times a power of ten, about `target` intervals. A max of 0 gives [0, 1].
export function niceTicks(max, target = 4) {
  if (!(max > 0)) return [0, 1];
  const raw = max / target;
  const power = Math.pow(10, Math.floor(Math.log10(raw)));
  const unit = raw / power;
  const step = Math.max(1, (unit <= 1 ? 1 : unit <= 2 ? 2 : unit <= 5 ? 5 : 10) * power);
  const ticks = [];
  for (let v = 0; v <= max + step * 1e-9; v += step) ticks.push(Math.round(v / step) * step);
  return ticks;
}

// The top of the y axis for these values: the first tick at or above the largest one.
export function niceMax(max, target = 4) {
  if (!(max > 0)) return 1;
  const ticks = niceTicks(max, target);
  const last = ticks[ticks.length - 1];
  if (last >= max) return last;
  return last + (ticks.length > 1 ? ticks[1] - ticks[0] : 1);
}

function round(n) {
  return Math.round(n * 100) / 100;
}

// Indexes of the x labels: the first, the last and evenly spaced ones between, at most `limit`.
export function xTickIndexes(count, limit = MAX_X_TICKS) {
  if (count <= 0) return [];
  if (count <= limit) return Array.from({ length: count }, (_, i) => i);
  const out = [];
  for (let i = 0; i < limit; i += 1) out.push(Math.round((i * (count - 1)) / (limit - 1)));
  return Array.from(new Set(out));
}

// Moves labels apart so two are never closer than `gap` px; keeps them inside [min, max].
export function spreadLabels(items, gap, min, max) {
  const sorted = items.slice().sort((a, b) => a.y - b.y);
  for (let i = 0; i < sorted.length; i += 1) {
    const floor = i === 0 ? min : sorted[i - 1].y + gap;
    if (sorted[i].y < floor) sorted[i].y = floor;
  }
  for (let i = sorted.length - 1; i >= 0; i -= 1) {
    const ceil = i === sorted.length - 1 ? max : sorted[i + 1].y - gap;
    if (sorted[i].y > ceil) sorted[i].y = ceil;
  }
  return sorted;
}

// layoutChart({ width, height, series: [{ name, values: [n, ...] }], kind: 'area' | 'line', yMax,
//   margin }) -> { plot, xTicks: [{index, x}], yTicks: [{value, y}], paths: [{name, d}],
//   points: [{run, x, y, name, value}], labels: [{name, y}], floor, yMax }.
// `values` are counts per run, oldest first; an area stacks the series in order (the first one on
// the floor). `yMax` is the top of the axis (default: the largest value rounded up to a tick).
export function layoutChart({ width, height, series, kind, yMax, margin }) {
  const m = Object.assign({}, MARGIN, margin || {});
  const runs = series.length ? series[0].values.length : 0;
  const plot = { x: m.left, y: m.top, w: Math.max(1, width - m.left - m.right), h: Math.max(1, height - m.top - m.bottom) };
  const floor = plot.y + plot.h;
  const stacked = kind === 'area';
  const totals = [];
  for (let r = 0; r < runs; r += 1) {
    totals.push(stacked ? series.reduce((n, s) => n + (s.values[r] || 0), 0) : Math.max(0, ...series.map((s) => s.values[r] || 0)));
  }
  const peak = Math.max(0, ...totals);
  const top = Number.isFinite(yMax) && yMax > 0 ? yMax : niceMax(peak);
  const xAt = (r) => (runs <= 1 ? plot.x + plot.w / 2 : plot.x + (plot.w * r) / (runs - 1));
  const yAt = (v) => floor - (plot.h * Math.min(v, top)) / top;
  const yTicks = niceTicks(top).filter((v) => v <= top).map((value) => ({ value, y: round(yAt(value)) }));
  const xTicks = xTickIndexes(runs).map((index) => ({ index, x: round(xAt(index)) }));
  const paths = [];
  const points = [];
  const below = new Array(runs).fill(0);
  for (const s of series) {
    const upper = [];
    const lower = [];
    for (let r = 0; r < runs; r += 1) {
      const v = s.values[r] || 0;
      const base = stacked ? below[r] : 0;
      const y = yAt(base + v);
      upper.push([round(xAt(r)), round(y)]);
      lower.push([round(xAt(r)), round(yAt(base))]);
      points.push({ run: r, x: round(xAt(r)), y: round(y), name: s.name, value: v });
      if (stacked) below[r] += v;
    }
    if (runs < 2) continue; // one run: a point, no path
    const line = upper.map((p, i) => (i ? 'L' : 'M') + p[0] + ' ' + p[1]).join(' ');
    const d = stacked
      ? line + ' ' + lower.reverse().map((p) => 'L' + p[0] + ' ' + p[1]).join(' ') + ' Z'
      : line;
    paths.push({ name: s.name, d });
  }
  // direct labels at the right end: the last run, spread apart
  const labels = [];
  if (runs) {
    const last = runs - 1;
    const at = points.filter((p) => p.run === last);
    const mids = stacked
      ? at.map((p, i) => {
        const lowerEdge = i === 0 ? floor : at[i - 1].y;
        return { name: p.name, y: (p.y + lowerEdge) / 2 };
      })
      : at.map((p) => ({ name: p.name, y: p.y }));
    const wanted = mids.filter((l) => at.find((p) => p.name === l.name).value > 0 || !stacked);
    const spread = spreadLabels(wanted.map((l) => Object.assign({}, l)), LABEL_GAP, plot.y + 4, floor - 4);
    // a label belongs at its line end: when two ends are closer than a label is tall, nudging them
    // apart would stack them away from their lines, so none is drawn and the legend names the series
    const moved = spread.some((l) => Math.abs(l.y - wanted.find((w) => w.name === l.name).y) > LABEL_NUDGE);
    if (!moved) for (const l of spread) labels.push({ name: l.name, y: round(l.y) });
  }
  return { plot, floor, yMax: top, xTicks, yTicks, paths, points, labels };
}

// Series for the charts from the trend runs: `field` is 'counts' or 'kinds', `names` the order.
export function buildSeries(runs, field, names) {
  return names.map((name) => ({ name, values: runs.map((r) => (r[field] && r[field][name]) || 0) }));
}

// The y axis top for the visible series only (criterion 31): a stacked area adds them.
export function yMaxFor(series, kind) {
  const runs = series.length ? series[0].values.length : 0;
  let peak = 0;
  for (let r = 0; r < runs; r += 1) {
    const col = series.map((s) => s.values[r] || 0);
    peak = Math.max(peak, kind === 'area' ? col.reduce((a, b) => a + b, 0) : Math.max(0, ...col));
  }
  return niceMax(peak);
}

// "Findings by severity over 12 runs, from 3 to 9 high": the first series with any finding, first
// run to last. `null` when every series is zero.
export function summaryFacts(series) {
  const s = series.find((x) => x.values.some((v) => v > 0));
  if (!s) return null;
  return { name: s.name, from: s.values[0], to: s.values[s.values.length - 1] };
}

// The tooltip position: the index of the point nearest to x (a pixel), -1 for an empty chart.
export function nearestRun(xTicksCount, plot, x) {
  if (xTicksCount <= 0) return -1;
  if (xTicksCount === 1) return 0;
  const ratio = (x - plot.x) / plot.w;
  return Math.max(0, Math.min(xTicksCount - 1, Math.round(ratio * (xTicksCount - 1))));
}

// The next point for an arrow key, never leaving 0..count-1.
export function stepRun(index, count, key) {
  if (count <= 0) return -1;
  if (key === 'ArrowRight') return Math.min(count - 1, index < 0 ? 0 : index + 1);
  if (key === 'ArrowLeft') return Math.max(0, index < 0 ? count - 1 : index - 1);
  if (key === 'Home') return 0;
  if (key === 'End') return count - 1;
  return index;
}

// A short x label for a run: "11-19", with the time ("11-19 13:54") when two runs share the day.
export function runLabels(runs) {
  const days = runs.map((r) => String(r.date || r.id).slice(5, 10));
  return runs.map((r, i) => {
    const raw = String(r.date || r.id);
    const shared = days.filter((d) => d === days[i]).length > 1;
    return shared ? days[i] + ' ' + raw.slice(11, 16) : days[i];
  });
}

export const MARKERS = ['circle', 'square', 'triangle', 'diamond', 'cross', 'star', 'dot'];

// The SVG element a marker of shape number `index` (0..6, then it repeats) at (x, y) is drawn with:
// [tag, attributes]. Only `circle`, `rect` and `path` are used.
export function markerShape(index, x, y, r = 4) {
  const shape = MARKERS[index % MARKERS.length];
  const f = (n) => Math.round(n * 100) / 100;
  switch (shape) {
    case 'square': return ['rect', { x: f(x - r), y: f(y - r), width: f(2 * r), height: f(2 * r) }];
    case 'triangle': return ['path', { d: `M${f(x)} ${f(y - r - 1)} L${f(x + r + 1)} ${f(y + r)} L${f(x - r - 1)} ${f(y + r)} Z` }];
    case 'diamond': return ['path', { d: `M${f(x)} ${f(y - r - 1)} L${f(x + r + 1)} ${f(y)} L${f(x)} ${f(y + r + 1)} L${f(x - r - 1)} ${f(y)} Z` }];
    case 'cross': return ['path', { d: `M${f(x - r)} ${f(y)} H${f(x + r)} M${f(x)} ${f(y - r)} V${f(y + r)}`, 'data-shape': 'cross' }];
    case 'star': {
      const pts = [];
      for (let i = 0; i < 10; i += 1) {
        const a = (Math.PI / 5) * i - Math.PI / 2;
        const rad = i % 2 ? r * 0.5 : r + 1.5;
        pts.push((i ? 'L' : 'M') + f(x + rad * Math.cos(a)) + ' ' + f(y + rad * Math.sin(a)));
      }
      return ['path', { d: pts.join(' ') + ' Z' }];
    }
    case 'dot': return ['circle', { cx: f(x), cy: f(y), r: f(r * 0.55) }];
    default: return ['circle', { cx: f(x), cy: f(y), r }];
  }
}
