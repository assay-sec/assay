// The NOC wall (alert-panel S7, criteria 57 to 65): one full-window screen for a monitor. Every text
// from an advisory, a headline or a project goes in with textContent; the wall writes no link at all
// (a headline names its source, the advisory id is plain text), uses no remote resource and no inline
// handler. It asks only the local server for `GET /api/alerts/wall`, every 60 seconds, without
// reloading the page, and never starts an update.
// ctx: { api(method, path, body, signal), mount?, now?, timers?, reduced?, measure?, aside?(on), exit(), onLeave(fn) }
import { add, button, clear, h } from './dom.js';
import { t } from './i18n.js';
import {
  CAPS, LEVELS, RELOAD_MS, RELOAD_TIMEOUT_MS, SCAN_COMMAND, WALL_COMMAND, capped, clockText, counterCards, emptyKind,
  failingSources, feedGroups, fitCount, freshCritical, criticalIds, keyAction, levelOf, live, mark, omittedHeadlines,
  projectNames, relative, rowTitle, sortedTiles, status, tickerItems, tileView, trimFeed, updateAge,
} from './wall-model.js';

function badge(level, cls) {
  const meta = LEVELS[level] || LEVELS.notice;
  const b = h('span', 'wl-badge wl-lv-' + level + (cls ? ' ' + cls : ''));
  add(b, h('span', 'wl-sym', meta.symbol), h('span', 'wl-word', t(meta.key)));
  b.setAttribute('aria-label', t(meta.key));
  return b;
}

function ageText(a) {
  return t(a.key, a.values);
}

// One audio context for the whole wall, made on the first beep (after the user's click) and closed
// when the wall is left, so a long night of alerts does not open hundreds of contexts.
function makeBeeper() {
  let ac = null;
  return {
    beep() {
      try {
        if (!ac) {
          const Ctx = globalThis.AudioContext || globalThis.webkitAudioContext;
          if (!Ctx) return;
          ac = new Ctx();
        }
        if (ac.state === 'suspended' && typeof ac.resume === 'function') ac.resume();
        const osc = ac.createOscillator();
        const gain = ac.createGain();
        osc.frequency.value = 880;
        gain.gain.value = 0.15;
        osc.connect(gain);
        gain.connect(ac.destination);
        osc.start();
        osc.stop(ac.currentTime + 0.25);
      } catch (e) {
        // no audio device: nothing to do
      }
    },
    close() {
      try {
        if (ac && typeof ac.close === 'function') ac.close();
      } catch (e) {
        // already closed
      }
      ac = null;
    },
  };
}

// What the layout allows, measured on the real page. `fit` is how many of the drawn nodes fit their
// box (Infinity when nothing can be measured, as in Node); `over` says the box is cut.
const realMeasure = {
  fit(box, nodes) {
    if (typeof globalThis.getComputedStyle !== 'function' || !nodes.length || !box.clientHeight) return Infinity;
    const gap = parseFloat(globalThis.getComputedStyle(box).rowGap) || 0;
    const first = nodes[0].getBoundingClientRect();
    // the smallest block is an optimistic start; the overflow loop of fitInto takes away what does not fit
    const small = Math.min(...nodes.slice(0, 64).map((n) => n.getBoundingClientRect().height));
    return fitCount(box.clientHeight, box.clientWidth, { w: first.width, h: small, gap });
  },
  over(box) {
    return box.scrollHeight > box.clientHeight + 1;
  },
};

// Keep the nodes that fit the box and say the truth about the rest: `extra` is what the server left
// out, and the line under the box counts it together with what this cut removed.
function fitInto(box, nodes, extra, moreEl, say, measure) {
  moreEl.textContent = say(extra + nodes.length); // reserve the line before measuring
  const drop = (n) => {
    for (let i = nodes.length - 1; i >= n; i -= 1) if (nodes[i].parentNode) nodes[i].parentNode.removeChild(nodes[i]);
  };
  let kept = Math.min(nodes.length, Math.max(1, measure.fit(box, nodes)));
  drop(kept);
  while (kept > 1 && measure.over(box)) {
    kept -= 1;
    drop(kept);
  }
  const left = nodes.length - kept + extra;
  if (left) moreEl.textContent = say(left);
  else if (moreEl.parentNode) moreEl.parentNode.removeChild(moreEl);
  return left;
}

// The reload with a deadline: the request is aborted and the wall stops waiting, so one hung request
// never blocks the next reload.
function withDeadline(call, timers) {
  const ctrl = typeof AbortController === 'function' ? new AbortController() : null;
  let timer = null;
  const late = new Promise((_resolve, reject) => {
    timer = timers.setTimeout(() => {
      if (ctrl) ctrl.abort();
      reject(new Error('timeout'));
    }, RELOAD_TIMEOUT_MS);
  });
  const done = () => timers.clearTimeout(timer);
  const run = Promise.resolve().then(() => call(ctrl ? ctrl.signal : undefined));
  run.catch(() => {}); // an answer after the deadline is dropped, never an unhandled rejection
  return Promise.race([run, late]).then((v) => { done(); return v; }, (e) => { done(); throw e; });
}

export function renderWall(ctx) {
  const mount = ctx.mount || document.body;
  const clock = ctx.now || (() => new Date());
  const base = { setInterval: (f, ms) => window.setInterval(f, ms), clearInterval: (id) => window.clearInterval(id), setTimeout: (f, ms) => globalThis.setTimeout(f, ms), clearTimeout: (id) => globalThis.clearTimeout(id) };
  const pick = (name) => (...args) => ((ctx.timers && ctx.timers[name]) || base[name]).apply(ctx.timers || base, args);
  const timers = { setInterval: pick('setInterval'), clearInterval: pick('clearInterval'), setTimeout: pick('setTimeout'), clearTimeout: pick('clearTimeout') };
  const measure = ctx.measure || realMeasure;
  const sound = makeBeeper();
  if (ctx.aside) ctx.aside(true); // the shell behind the wall keeps no path in its attributes while the wall shows
  const reduced = ctx.reduced !== undefined ? ctx.reduced : Boolean(window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches);
  const mem = { payload: null, failed: false, okAt: null, seen: null, book: new Map(), sound: false, lit: '' };
  const refs = {};

  const root = h('div', 'wl-root' + (reduced ? ' wl-still' : ''));
  root.setAttribute('role', 'region');
  root.setAttribute('aria-label', t('wl_title'));
  mount.appendChild(root);

  // ---- status bar ---------------------------------------------------------------------------
  const bar = h('header', 'wl-bar');
  refs.state = h('div', 'wl-state');
  refs.state.setAttribute('role', 'status');
  refs.clock = h('time', 'wl-clock');
  refs.age = h('span', 'wl-age');
  refs.reload = h('span', 'wl-reload');
  const tools = h('div', 'wl-tools');
  refs.soundBtn = button(t('wl_sound_on'), { cls: 'btn small wl-btn', text: true });
  refs.soundBtn.hidden = true;
  refs.soundBtn.addEventListener('click', () => {
    mem.sound = !mem.sound;
    refs.soundBtn.children[refs.soundBtn.children.length - 1].textContent = t(mem.sound ? 'wl_sound_off' : 'wl_sound_on');
    if (mem.sound) sound.beep();
  });
  const fsBtn = button(t('wl_fullscreen'), { cls: 'btn small wl-btn' });
  fsBtn.addEventListener('click', () => toggleFullscreen());
  const exitBtn = button(t('wl_exit'), { cls: 'btn small wl-btn' });
  exitBtn.addEventListener('click', () => ctx.exit());
  const themeBtn = button(t('wl_theme'), { cls: 'btn small wl-btn' });
  themeBtn.addEventListener('click', () => {
    const el = document.documentElement;
    if (!el) return;
    const next = el.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
    el.setAttribute('data-theme', next);
    try {
      globalThis.localStorage.setItem('assay.ui.theme', next);
    } catch (e) {
      // no storage: the theme lasts until the page reloads
    }
  });
  add(tools, refs.soundBtn, themeBtn, fsBtn, exitBtn);
  const times = h('div', 'wl-times');
  add(times, refs.clock, refs.age, refs.reload);
  add(bar, refs.state, h('h1', 'wl-title', t('wl_title')), times, tools);

  refs.counters = h('div', 'wl-counters');
  refs.counters.setAttribute('role', 'list');
  refs.projects = h('section', 'wl-panel wl-projects');
  refs.alerts = h('section', 'wl-panel wl-alerts');
  refs.feed = h('section', 'wl-panel wl-feed');
  refs.ticker = h('footer', 'wl-ticker');
  const main = h('main', 'wl-main');
  add(main, refs.projects, refs.alerts, refs.feed);
  add(root, bar, refs.counters, main, refs.ticker);

  // ---- panels -------------------------------------------------------------------------------
  function drawState(now) {
    const level = status(mem, now);
    clear(refs.state);
    refs.state.className = 'wl-state wl-lv-' + level;
    add(refs.state, badge(level, 'wl-badge-big'));
    const p = mem.payload;
    if (level === 'stale') {
      const a = mem.failed && mem.okAt !== null ? relative(mem.okAt, now) : updateAge(p, now);
      add(refs.state, h('span', 'wl-state-note', ageText(a)));
    } else if (p && p.counters) {
      const critical = (p.critical || []).length;
      if (critical) add(refs.state, h('span', 'wl-state-note', t('wl_critical_count', { n: critical })));
    }
  }

  function drawTimes(now) {
    refs.clock.textContent = clockText(now);
    const age = mem.payload ? updateAge(mem.payload, now) : null;
    refs.age.textContent = !age ? t('wl_loading') : age.key === 'wl_age_never' ? ageText(age) : t('wl_updated', { age: ageText(age) });
    refs.reload.textContent = mem.okAt === null ? '' : t('wl_reloaded', { age: ageText(relative(mem.okAt, now)) });
    refs.reload.className = 'wl-reload' + (mem.failed ? ' wl-reload-failed' : '');
    if (mem.failed) refs.reload.textContent = t('wl_reload_failed') + (mem.okAt === null ? '' : ' · ' + t('wl_reloaded', { age: ageText(relative(mem.okAt, now)) }));
  }

  function drawCounters() {
    clear(refs.counters);
    for (const c of counterCards(mem.payload)) {
      const card = h('div', 'wl-counter wl-tone-' + c.tone);
      card.setAttribute('role', 'listitem');
      add(card, h('strong', 'wl-counter-n', c.n), h('span', 'wl-counter-label', t('wl_counter_' + c.id)));
      if (c.id === 'projects') add(card, h('span', 'wl-counter-sub', t('wl_stale_projects', { n: c.extra })));
      if (c.id === 'sources') add(card, h('span', 'wl-counter-sub', t('wl_failed_sources', { n: c.extra })));
      add(refs.counters, card);
    }
  }

  function drawProjects(lit) {
    const p = mem.payload;
    clear(refs.projects);
    add(refs.projects, h('h2', 'wl-h', t('wl_projects')));
    const show = !p.settings || p.settings.show_labels !== false;
    const grid = h('div', 'wl-tiles');
    grid.setAttribute('role', 'list');
    const tiles = capped(sortedTiles(p.projects), CAPS.tiles, p.projects_more);
    const nodes = [];
    for (const raw of tiles.rows) {
      const v = tileView(raw, show);
      const tile = h('div', 'wl-tile wl-lv-' + v.level + (lit.refs.has(v.ref) ? ' wl-hot' : '') + (v.stale ? ' wl-tile-stale' : ''));
      tile.setAttribute('role', 'listitem');
      const name = v.anonymous ? t('wl_project_n', { n: v.n }) : v.text;
      if (v.full) tile.setAttribute('title', v.full);
      add(tile, badge(v.level, 'wl-badge-small'), h('span', 'wl-tile-name', name),
        h('span', 'wl-tile-count', t('wl_open_n', { n: v.open })));
      if (v.stale) add(tile, h('span', 'wl-tile-stale-note', t('wl_stale_scan')));
      add(grid, tile);
      nodes.push(tile);
    }
    add(refs.projects, grid);
    const more = h('p', 'wl-more wl-more-projects');
    add(refs.projects, more);
    // the line counts what the server left out and what the screen cannot hold: worst shown first
    fitInto(grid, nodes, tiles.more, more, (n) => t('wl_more_projects', { n }), measure);
  }

  function drawAlerts(lit) {
    const p = mem.payload;
    clear(refs.alerts);
    add(refs.alerts, h('h2', 'wl-h', t('wl_alerts')));
    const kind = emptyKind(p);
    if (kind === 'no_projects') {
      add(refs.alerts, h('p', 'wl-empty', t('wl_no_projects')), h('code', 'wl-code', SCAN_COMMAND));
      return;
    }
    if (kind === 'no_alerts') {
      add(refs.alerts, h('p', 'wl-empty wl-lv-ok-text', t('wl_nothing_new')));
      return;
    }
    const show = !p.settings || p.settings.show_labels !== false;
    const list = h('ol', 'wl-rows');
    const rows = capped(p.alerts, CAPS.alerts, p.alerts_more);
    const nodes = [];
    for (const a of rows.rows) {
      const level = levelOf(a.level);
      const row = h('li', 'wl-row wl-lv-' + level + '-row' + (lit.ids.has(a.id) ? ' wl-hot' : ''));
      const who = projectNames([a.ref], p.projects, show).map((v) => (v.anonymous ? t('wl_project_n', { n: v.n }) : v.text));
      const title = rowTitle(a);
      add(row, badge(level, 'wl-badge-small'), h('span', 'wl-type', t('wl_type_' + a.type)),
        h('span', 'wl-pkg', title.pkg), h('span', 'wl-adv', a.type === 'eol' ? a.eol_date : title.id), h('span', 'wl-who', who.join(', ')));
      add(list, row);
      nodes.push(row);
    }
    add(refs.alerts, list);
    const more = h('p', 'wl-more');
    add(refs.alerts, more);
    fitInto(list, nodes, rows.more, more, (n) => t('wl_more', { n }), measure);
  }

  function drawFeed() {
    const p = mem.payload;
    clear(refs.feed);
    add(refs.feed, h('h2', 'wl-h', t('wl_world')));
    const groups = feedGroups(p);
    if (!groups.length) {
      add(refs.feed, h('p', 'wl-empty', t('wl_no_feed')), h('code', 'wl-code', 'assay alerts update'));
      return;
    }
    const show = !p.settings || p.settings.show_labels !== false;
    const cols = h('div', 'wl-groups');
    add(refs.feed, cols);
    let tail = null;
    const paint = (per, dropGroups) => {
      clear(cols);
      if (tail && tail.parentNode) tail.parentNode.removeChild(tail);
      tail = null;
      const cut = trimFeed(groups, per, dropGroups);
      for (const g of cut.groups) {
        const box = h('div', 'wl-group');
        add(box, h('h3', 'wl-group-h', t('wl_group_' + g.group)));
        const list = h('ul', 'wl-items');
        for (const i of g.items) {
          const li = h('li', 'wl-item');
          add(li, h('span', 'wl-item-date', String(i.date || '').slice(5, 10)), h('span', 'wl-item-title', i.title));
          const meta = h('span', 'wl-item-meta');
          add(meta, h('span', 'wl-item-source', i.source));
          for (const prod of i.products || []) add(meta, h('span', 'wl-chip', prod));
          const hit = projectNames(i.matches, p.projects, show);
          for (const v of hit.slice(0, 2)) {
            add(meta, h('span', 'wl-chip wl-chip-match', t('wl_matches') + ' ' + (v.anonymous ? t('wl_project_n', { n: v.n }) : v.text)));
          }
          if (hit.length > 2) add(meta, h('span', 'wl-chip wl-chip-match', t('wl_more', { n: hit.length - 2 })));
          add(li, meta);
          add(list, li);
        }
        add(box, list);
        if (g.more) add(box, h('p', 'wl-more wl-group-more', t('wl_more', { n: g.more })));
        add(cols, box);
      }
      if (cut.dropped) {
        tail = h('p', 'wl-more', t('wl_more', { n: cut.dropped }));
        add(refs.feed, tail);
      }
    };
    // the server sent at most four items per group; show as many as the box holds, the rest is counted
    let per = 4;
    let dropGroups = 0;
    paint(per, dropGroups);
    while (measure.over(cols)) {
      if (per > 1) per -= 1;
      else if (groups.length - dropGroups > 1) dropGroups += 1;
      else break;
      paint(per, dropGroups);
    }
  }

  function drawTicker() {
    clear(refs.ticker);
    // reduced motion: a still strip of two lines with the headlines the feed does not list
    const items = reduced ? omittedHeadlines(mem.payload) : tickerItems(mem.payload);
    refs.ticker.tabIndex = 0;
    refs.ticker.setAttribute('aria-label', t('wl_ticker'));
    if (!items.length) {
      const none = reduced && tickerItems(mem.payload).length ? 'wl_ticker_in_feed' : 'wl_no_headlines';
      add(refs.ticker, h('span', 'wl-ticker-empty', t(none)));
      return;
    }
    const track = h(reduced ? 'p' : 'ul', 'wl-track' + (reduced ? ' wl-static' : ''));
    const fill = (parent, hidden) => {
      for (const i of items) {
        const li = h(reduced ? 'span' : 'li', 'wl-headline');
        add(li, h('span', 'wl-headline-source', i.source), h('span', 'wl-headline-title', i.title));
        if (hidden) li.setAttribute('aria-hidden', 'true');
        add(parent, li);
      }
    };
    fill(track, false);
    if (!reduced) fill(track, true); // the copy makes the scroll seamless; hidden from assistive tech
    add(refs.ticker, track);
  }

  function drawAll(now) {
    const lit = live(mem.book, now.getTime());
    mem.book = lit.book;
    mem.lit = Array.from(lit.ids).sort().join(',');
    drawState(now);
    drawCounters();
    if (!mem.payload) return;
    drawProjects(lit);
    drawAlerts(lit);
    drawFeed();
  }

  // ---- reload -------------------------------------------------------------------------------
  let busy = false;
  let stopped = false;
  async function reload() {
    if (busy || stopped) return;
    busy = true;
    try {
      const payload = await withDeadline((signal) => ctx.api('GET', '/api/alerts/wall', undefined, signal), timers);
      if (stopped) {
        busy = false;
        return;
      }
      const now = clock();
      const fresh = freshCritical(mem.seen, payload);
      mem.seen = criticalIds(payload);
      mem.book = mark(mem.book, fresh, now.getTime());
      mem.payload = payload;
      mem.failed = false;
      mem.okAt = now.getTime();
      refs.soundBtn.hidden = !(payload.settings && payload.settings.sound === true);
      if (fresh.length && mem.sound) sound.beep();
      drawAll(now);
      drawTicker();
    } catch (e) {
      if (stopped) {
        busy = false;
        return;
      }
      mem.failed = true; // keep the last data on screen; the status says STALE
      drawState(clock());
    }
    busy = false;
    if (!stopped) drawTimes(clock());
  }

  function tick() {
    const now = clock();
    drawTimes(now);
    drawState(now);
    const lit = live(mem.book, now.getTime());
    if (mem.payload && Array.from(lit.ids).sort().join(',') !== mem.lit) drawAll(now);
  }

  // ---- keys and full screen ---------------------------------------------------------------------
  function toggleFullscreen() {
    try {
      const doc = document;
      const result = doc.fullscreenElement ? doc.exitFullscreen() : doc.documentElement.requestFullscreen();
      if (result && typeof result.catch === 'function') result.catch(() => {});
    } catch (e) {
      // full screen denied or missing: the wall keeps working
    }
  }

  function onKey(event) {
    const action = keyAction(event);
    if (action === 'exit') {
      if (event.preventDefault) event.preventDefault();
      ctx.exit();
    } else if (action === 'fullscreen') {
      if (event.preventDefault) event.preventDefault();
      toggleFullscreen();
    }
  }
  document.addEventListener('keydown', onKey);
  // a resized window changes what fits: draw again so the "+N more" counts stay true
  const onResize = () => { if (mem.payload) drawAll(clock()); };
  if (typeof window.addEventListener === 'function') window.addEventListener('resize', onResize);

  drawState(clock());
  drawTimes(clock());
  drawCounters();
  const clockTimer = timers.setInterval(tick, 1000);
  const reloadTimer = timers.setInterval(reload, RELOAD_MS);
  reload();

  const stop = () => {
    stopped = true;
    timers.clearInterval(clockTimer);
    timers.clearInterval(reloadTimer);
    document.removeEventListener('keydown', onKey);
    if (typeof window.removeEventListener === 'function') window.removeEventListener('resize', onResize);
    sound.close();
    if (ctx.aside) ctx.aside(false);
    if (root.parentNode) root.parentNode.removeChild(root);
  };
  if (ctx.onLeave) ctx.onLeave(stop);
  return { root, reload, tick, stop, memory: mem, failingSources: () => failingSources(mem.payload) };
}
