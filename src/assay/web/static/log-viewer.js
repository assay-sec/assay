// The log viewer shared by the Logs and the Live views (live-logs S2, S3): a toolbar (search,
// stream and level filters, wrap, jump to error, copy, download, follow) over a virtualized list of
// fixed-height rows (20 px; at most 200 in the DOM). Every text goes in with textContent; the line is
// plain text (ANSI is stripped by the server), never HTML. Spacers are SVG elements with a `height`
// attribute, so the page needs no inline style (CSP).
import { add, button, clear, h } from './dom.js';
import { t } from './i18n.js';
import {
  clock, copyText, filterIndexes, hasError, heightPrefix, highlightParts, LEVELS, marker, mergeBatch,
  newStore, nextError, paramsFromFilter, prettyJson, resetSource, ROW_H, rowClass, STREAMS,
  windowByHeights, windowLines, groupDigits,
} from './logs-model.js';

const WRAP_KEY = 'assay.ui.logwrap';
const JSON_KEY = 'assay.ui.logjson';
const SVG = 'http://www.w3.org/2000/svg';

function readWrap() {
  try {
    return window.localStorage.getItem(WRAP_KEY) === '1';
  } catch (e) {
    return false;
  }
}

// JSON lines show indented unless the person chose "show raw" (default: indented).
function readJson() {
  try {
    return window.localStorage.getItem(JSON_KEY) !== '0';
  } catch (e) {
    return true;
  }
}

function writeJson(on) {
  try {
    window.localStorage.setItem(JSON_KEY, on ? '1' : '0');
  } catch (e) {
    // storage is a convenience, never a requirement
  }
}

function writeWrap(on) {
  try {
    window.localStorage.setItem(WRAP_KEY, on ? '1' : '0');
  } catch (e) {
    // storage is a convenience, never a requirement
  }
}

function spacer() {
  const s = document.createElementNS(SVG, 'svg');
  s.setAttribute('class', 'log-spacer');
  s.setAttribute('width', '1');
  s.setAttribute('height', '0');
  s.setAttribute('aria-hidden', 'true');
  return s;
}

// options: { filter, onFilter(filter), showSource, live, onDownload(), onFollow(on) }
export function createViewer(options) {
  const opts = options || {};
  const state = {
    store: newStore(),
    filter: opts.filter || { q: '', streams: [], level: '' },
    indexes: [],
    wrap: readWrap(),
    pretty: readJson(),
    showSource: !!opts.showSource,
    follow: opts.live ? opts.follow !== false : false,
    paused: false,
    pending: [],
    target: -1, // the filtered position of the row "jump to error" landed on
    measured: new WeakMap(),
    prefix: null,
    prefixKey: '',
    scheduled: false,
    programmatic: false,
    charWidth: 0,
  };

  const el = h('section', 'log-viewer');
  // ---- toolbar ---------------------------------------------------------------------------------------
  const bar = h('div', 'log-bar');
  const search = h('input', 'log-search');
  search.type = 'search';
  search.placeholder = t('logs_search');
  search.setAttribute('aria-label', t('logs_search'));
  search.value = state.filter.q;
  const streamBox = h('div', 'log-chips');
  streamBox.setAttribute('role', 'group');
  streamBox.setAttribute('aria-label', t('logs_streams'));
  const streamButtons = new Map();
  for (const name of STREAMS) {
    const b = h('button', 'chip', t('stream_' + name));
    b.type = 'button';
    b.addEventListener('click', () => {
      const set = new Set(state.filter.streams);
      if (set.has(name)) set.delete(name);
      else set.add(name);
      state.filter = { ...state.filter, streams: STREAMS.filter((s) => set.has(s)) };
      changed();
    });
    streamButtons.set(name, b);
    add(streamBox, b);
  }
  const level = h('select', 'log-level');
  level.setAttribute('aria-label', t('logs_level'));
  const any = h('option', null, t('logs_level_any'));
  any.value = '';
  add(level, any);
  for (const name of LEVELS) {
    const o = h('option', null, t('logs_level_from', { level: t('level_' + name) }));
    o.value = name;
    add(level, o);
  }
  level.value = state.filter.level;
  const count = h('span', 'log-count muted');
  count.setAttribute('aria-live', 'polite');
  const wrapButton = button(t('logs_wrap'), { cls: 'btn small', text: false, icon: 'wrap' });
  const jsonButton = button(t('logs_json'), { cls: 'btn small', text: false, icon: 'json' });
  const jump = button(t('logs_jump_error'), { cls: 'btn small', text: false, icon: 'alert' });
  const copy = button(t('logs_copy'), { cls: 'btn small', text: false, icon: 'copy' });
  const download = button(t('logs_download'), { cls: 'btn small', text: false, icon: 'download' });
  const followButton = opts.live ? button(t('live_pause'), { cls: 'btn small', icon: 'pause' }) : null;
  add(bar, search, streamBox, level, count, h('span', 'log-spacer-flex'));
  if (followButton) add(bar, followButton);
  add(bar, wrapButton, jsonButton, jump, copy, download);
  const note = h('div', 'log-note muted');
  note.setAttribute('role', 'status');
  note.hidden = true;
  const progress = h('div', 'log-progress muted');
  progress.hidden = true;
  const pendingBar = h('button', 'log-pending');
  pendingBar.type = 'button';
  pendingBar.hidden = true;

  // ---- the scroller and its rows -------------------------------------------------------------------
  const scroller = h('div', 'log-scroll');
  scroller.tabIndex = 0;
  scroller.setAttribute('role', 'region');
  scroller.setAttribute('aria-label', t('logs_region'));
  const top = spacer();
  const rows = h('div', 'log-rows');
  const bottom = spacer();
  const empty = h('div', 'log-empty muted');
  empty.hidden = true;
  add(scroller, top, rows, bottom, empty);
  const probe = h('span', 'log-probe', 'MMMMMMMMMM');
  probe.setAttribute('aria-hidden', 'true');
  add(el, bar, note, progress, pendingBar, scroller, probe);

  function charsPerRow() {
    if (!state.charWidth) {
      const w = probe.getBoundingClientRect().width / 10;
      state.charWidth = w > 0 ? w : 7.2;
    }
    const gutter = state.showSource ? 230 : 130;
    return Math.max(20, Math.floor((scroller.clientWidth - gutter) / state.charWidth));
  }

  function jumpState() {
    jump.disabled = !hasError(state.store.lines, state.indexes);
    jump.title = jump.disabled ? t('logs_no_error') : t('logs_jump_error');
  }

  function syncControls() {
    for (const [name, b] of streamButtons) {
      b.setAttribute('aria-pressed', state.filter.streams.includes(name) ? 'true' : 'false');
    }
    wrapButton.setAttribute('aria-pressed', state.wrap ? 'true' : 'false');
    jsonButton.setAttribute('aria-pressed', state.pretty ? 'true' : 'false');
    jsonButton.title = state.pretty ? t('logs_json_raw') : t('logs_json');
    scroller.classList.toggle('wrap', state.wrap);
    scroller.classList.toggle('pretty', state.pretty);
    const total = state.store.lines.length;
    const active = !!(state.filter.q || state.filter.streams.length || state.filter.level);
    count.textContent = active
      ? t('logs_count', { n: groupDigits(state.indexes.length), total: groupDigits(total) })
      : t('logs_count_all', { total: groupDigits(total) });
    if (followButton) {
      const label = state.follow ? t('live_pause') : t('live_follow');
      followButton.title = label;
      followButton.querySelector('.btn-text').textContent = label;
      followButton.setAttribute('aria-pressed', state.follow ? 'true' : 'false');
    }
    pendingBar.hidden = state.pending.length === 0;
    pendingBar.textContent = t('live_new_lines', { n: groupDigits(state.pending.length) });
    jumpState();
  }

  function recompute() {
    state.indexes = filterIndexes(state.store.lines, state.filter);
    state.prefix = null;
    empty.hidden = state.indexes.length > 0 || state.store.lines.length === 0;
    if (state.store.lines.length === 0) {
      empty.hidden = !opts.emptyText;
      empty.textContent = opts.emptyText || '';
    } else if (!state.indexes.length) {
      empty.hidden = false;
      empty.textContent = t('logs_no_match');
    }
    syncControls();
  }

  function paintRow(rec, position) {
    const row = h('div', rowClass(rec));
    if (position === state.target) row.classList.add('is-target');
    const ts = h('span', 'log-ts', clock(rec.ts));
    ts.title = String(rec.ts || '');
    add(row, ts);
    if (state.showSource) add(row, h('span', 'log-src', rec.source));
    add(row, h('span', 'log-mark', marker(rec)));
    const text = h('span', 'log-text');
    const shown = state.pretty ? prettyJson(rec.line) : null;
    if (shown !== null) row.classList.add('is-json');
    for (const part of highlightParts(shown === null ? rec.line : shown, state.filter.q)) {
      if (part.hit) add(text, h('mark', null, part.text));
      else text.appendChild(document.createTextNode(part.text));
    }
    add(row, text);
    return row;
  }

  function render() {
    state.scheduled = false;
    const total = state.indexes.length;
    const viewport = Math.max(ROW_H, scroller.clientHeight);
    let win;
    const variable = state.wrap || state.pretty; // rows of different heights
    if (variable) {
      const chars = charsPerRow();
      const key = chars + ':' + total + ':' + state.wrap;
      if (!state.prefix || state.prefixKey !== key) {
        state.prefix = heightPrefix(state.store.lines, state.indexes, chars, state.measured,
          ROW_H, 0, state.wrap);
        state.prefixKey = key;
      }
      win = windowByHeights({ prefix: state.prefix, scrollTop: scroller.scrollTop, viewport });
    } else {
      win = windowLines({ total, scrollTop: scroller.scrollTop, viewport });
    }
    clear(rows);
    for (let p = win.start; p < win.end; p += 1) {
      add(rows, paintRow(state.store.lines[state.indexes[p]], p));
    }
    top.setAttribute('height', String(win.before));
    bottom.setAttribute('height', String(win.after));
    if (variable) remeasure(win);
  }

  // Wrapped rows have the height they were drawn with; a difference from the estimate is kept and
  // the next paint uses it (once per scroll, so the list never loops).
  function remeasure(win) {
    let differs = false;
    let p = win.start;
    for (const row of rows.children) {
      const rec = state.store.lines[state.indexes[p]];
      const real = row.offsetHeight;
      if (rec && real > 0 && state.measured.get(rec) !== real) {
        state.measured.set(rec, real);
        differs = true;
      }
      p += 1;
    }
    if (differs) state.prefix = null;
  }

  function schedule() {
    if (state.scheduled) return;
    state.scheduled = true;
    window.requestAnimationFrame(render);
  }

  function scrollToBottom() {
    state.programmatic = true;
    scroller.scrollTop = scroller.scrollHeight;
    window.requestAnimationFrame(() => { state.programmatic = false; });
  }

  function scrollToPosition(p) {
    const y = (state.wrap || state.pretty) && state.prefix ? state.prefix[p] : p * ROW_H;
    state.programmatic = true;
    scroller.scrollTop = Math.max(0, y - scroller.clientHeight / 2);
    window.requestAnimationFrame(() => { state.programmatic = false; });
  }

  function changed() {
    state.target = -1;
    recompute();
    render();
    if (opts.onFilter) opts.onFilter(state.filter);
  }

  // ---- behaviour ---------------------------------------------------------------------------------------
  let timer = null;
  search.addEventListener('input', () => {
    state.filter = { ...state.filter, q: search.value };
    window.clearTimeout(timer);
    timer = window.setTimeout(changed, 120);
  });
  level.addEventListener('change', () => {
    state.filter = { ...state.filter, level: level.value };
    changed();
  });
  wrapButton.addEventListener('click', () => {
    state.wrap = !state.wrap;
    writeWrap(state.wrap);
    state.prefix = null;
    syncControls();
    render();
  });
  jsonButton.addEventListener('click', () => {
    state.pretty = !state.pretty;
    writeJson(state.pretty);
    state.prefix = null;
    syncControls();
    render();
  });
  jump.addEventListener('click', () => {
    const p = nextError(state.store.lines, state.indexes, state.target);
    if (p < 0) return;
    state.target = p;
    if (opts.live) setFollow(false);
    render();
    scrollToPosition(p);
    render();
  });
  copy.addEventListener('click', async () => {
    const out = copyText(state.store.lines, state.indexes, state.showSource);
    try {
      await navigator.clipboard.writeText(out.text);
      say(out.cut ? t('logs_copy_cut', { n: groupDigits(out.count) }) : t('logs_copied'));
    } catch (e) {
      manualCopy(out.text);
    }
  });
  download.addEventListener('click', () => {
    if (opts.onDownload) opts.onDownload();
  });
  scroller.addEventListener('scroll', () => {
    schedule();
    if (!opts.live || state.programmatic) return;
    const away = scroller.scrollHeight - scroller.scrollTop - scroller.clientHeight;
    if (away > 40 && state.follow) setFollow(false);
    else if (away <= 4 && !state.follow) setFollow(true);
  });
  if (followButton) followButton.addEventListener('click', () => setFollow(!state.follow));
  pendingBar.addEventListener('click', () => setFollow(true));
  if (typeof ResizeObserver === 'function') new ResizeObserver(schedule).observe(scroller);

  let noteTimer = null;
  function say(text) {
    note.hidden = false;
    clear(note);
    note.textContent = text;
    window.clearTimeout(noteTimer);
    noteTimer = window.setTimeout(() => { note.hidden = true; }, 4000);
  }

  function manualCopy(text) {
    note.hidden = false;
    clear(note);
    const box = h('textarea', 'log-manual');
    box.readOnly = true;
    box.value = text.slice(0, 200000);
    add(note, h('span', null, t('logs_copy_manual')), box);
    box.focus();
    box.select();
  }

  function flushPending() {
    if (!state.pending.length) return;
    const batches = state.pending;
    state.pending = [];
    for (const b of batches) mergeBatch(state.store, b);
  }

  function setFollow(on) {
    if (!opts.live) return;
    state.follow = on;
    state.paused = !on;
    if (on) {
      flushPending();
      recompute();
      render();
      scrollToBottom();
      render();
    }
    syncControls();
    if (opts.onFollow) opts.onFollow(on);
  }

  // ---- what the views call ----------------------------------------------------------------------------
  const api = {
    el,
    get store() { return state.store; },
    get filter() { return state.filter; },
    get count() { return state.store.lines.length; },
    setShowSource(on) {
      state.showSource = !!on;
      state.charWidth = 0;
      state.prefix = null;
      render();
    },
    setFilter(filter) {
      state.filter = { ...filter };
      search.value = state.filter.q;
      level.value = state.filter.level;
      recompute();
      render();
    },
    // A batch from a page or a stream. Paused: it waits in memory and only the count shows.
    addBatch(batch) {
      if (state.paused && opts.live) {
        state.pending.push(batch);
        syncControls();
        return;
      }
      const before = state.store.lines.length;
      mergeBatch(state.store, batch);
      if (state.store.lines.length === before && batch.lines.length === 0) return;
      recompute();
      render();
      if (state.follow) {
        scrollToBottom();
        render();
      }
    },
    reset(source) {
      resetSource(state.store, source);
      recompute();
      render();
    },
    clear() {
      state.store = newStore();
      state.pending = [];
      state.target = -1;
      recompute();
      render();
      scroller.scrollTop = 0;
    },
    setProgress(text) {
      progress.hidden = !text;
      progress.textContent = text || '';
    },
    setEmptyText(text) {
      opts.emptyText = text;
      recompute();
    },
    refresh() {
      recompute();
      render();
    },
    filterParams() {
      return paramsFromFilter(state.filter);
    },
    domRowCount() {
      return rows.children.length;
    },
    isFollowing() {
      return state.follow;
    },
    follow(on) {
      setFollow(on);
    },
    say,
  };
  recompute();
  render();
  return api;
}
