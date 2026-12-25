// The Live view (live-logs S3, criteria 35-45): the run in progress, its sources with a live state,
// a timeline and the stream of lines. The page loads the last 1 000 lines of every source, opens the
// multiplexed stream with the cursor of each source and, when the connection drops, reopens it with
// the newest cursors so no line repeats or goes missing. Every text goes in with textContent.
// ctx: { el, runId, data (the logs list), live, params, api, setParams, onLeave, go, runs }
import { add, button, clear, h, notice } from './dom.js';
import { t } from './i18n.js';
import { createViewer } from './log-viewer.js';
import { sourceRow, listboxKeys } from './logs-view.js';
import { filterFromParams, formatBytes, groupDigits, paramsFromFilter } from './logs-model.js';
import {
  backoff, countBatch, elapsed, endKey, isEnd, isExpired, newerRun, streamPath, TAIL_LINES, timelineBars,
  touchSource,
} from './live-model.js';
import { mountHunterLane } from './hunter-lane.js';
import { viewHeader } from './overview.js';

const SOURCES = [
  'scan', 'trivy', 'trivy-image', 'gitleaks', 'trufflehog', 'semgrep', 'opengrep', 'codeql', 'zizmor', 'checkov', 'kube-linter', 'licenses', 'supply-chain', 'osv', 'agent-config', 'controls',
  'docker', 'zap', 'nuclei', 'sqlmap', 'params', 'dalfox', 'canary', 'triage', 'fix-guide', 'hunter',
];
const SVG = 'http://www.w3.org/2000/svg';

// What the tab shows when nothing is running: the last run and a way to its logs.
export function renderIdle(ctx) {
  const root = ctx.el;
  add(root, viewHeader(t('live_title'), t('live_hint')));
  const last = ctx.runs && ctx.runs[0];
  const action = last
    ? button(t('live_open_logs'), { cls: 'btn primary', onClick: () => ctx.go('logs', { run: last.id }) })
    : null;
  add(root, notice('info', t('live_idle'), t('live_idle_hint'), action));
  // A run that starts while the tab is open (from the dashboard or from the CLI) takes over.
  const timer = window.setInterval(async () => {
    if (document.hidden) return;
    try {
      if (await ctx.api('GET', '/api/live')) ctx.redraw();
    } catch (e) {
      // the next tick tries again
    }
  }, 2000);
  ctx.onLeave(() => window.clearInterval(timer));
}

function timelineSvg(bars, onPick) {
  const box = h('div', 'tl');
  for (const bar of bars) {
    const row = h('button', 'tl-row status-' + bar.status);
    row.type = 'button';
    row.title = t('live_timeline_pick', { source: bar.source });
    row.setAttribute('aria-label', t('live_timeline_pick', { source: bar.source }));
    const svg = document.createElementNS(SVG, 'svg');
    svg.setAttribute('class', 'tl-svg');
    svg.setAttribute('viewBox', '0 0 100 10');
    svg.setAttribute('preserveAspectRatio', 'none');
    svg.setAttribute('aria-hidden', 'true');
    const track = document.createElementNS(SVG, 'rect');
    track.setAttribute('class', 'tl-track');
    track.setAttribute('x', '0');
    track.setAttribute('y', '0');
    track.setAttribute('width', '100');
    track.setAttribute('height', '10');
    const rect = document.createElementNS(SVG, 'rect');
    rect.setAttribute('class', 'tl-bar');
    rect.setAttribute('x', String(bar.x));
    rect.setAttribute('y', '1');
    rect.setAttribute('width', String(bar.width));
    rect.setAttribute('height', '8');
    rect.setAttribute('rx', '1.5');
    svg.appendChild(track);
    svg.appendChild(rect);
    add(row, h('span', 'tl-name', bar.source), svg, h('span', 'tl-state', bar.failed ? t('status_failed') : ''));
    row.addEventListener('click', () => onPick(bar.source));
    add(box, row);
  }
  return box;
}

export function renderLive(ctx) {
  const root = ctx.el;
  root.classList.add('view-fill', 'view-wide');
  add(root, viewHeader(t('live_title'), t('live_hint')));
  const runId = ctx.runId;
  const sources = (ctx.data.sources || []).map((s) => ({ ...s }));
  let live = ctx.data.live || { state: 'running', kind: 'scan', started: null };
  let params = { ...ctx.params, run: runId };
  let picked = params.source || '';
  let es = null;
  let attempt = 0;
  let retry = null;
  let ended = false;
  let expired = false;
  let connected = false;
  let listTimer = null;
  let watching = false;
  const timers = [];
  const cursors = {}; // the byte after the last line received of each source, also while paused

  // ---- the status line ---------------------------------------------------------------------------------
  const statusBar = h('div', 'live-status');
  const stateChip = h('span', 'live-chip');
  const kindText = h('span', 'muted');
  const clockText = h('span', 'live-clock muted');
  const totalText = h('span', 'muted');
  add(statusBar, stateChip, kindText, clockText, totalText);
  const timelineBox = h('div', 'live-timeline card');
  add(root, statusBar, timelineBox);

  // ---- the layout --------------------------------------------------------------------------------------
  const layout = h('div', 'logs-layout');
  const side = h('div', 'logs-sources');
  const list = h('div', 'src-list');
  list.setAttribute('role', 'listbox');
  list.setAttribute('aria-label', t('logs_sources'));
  add(side, h('h2', 'side-title', t('logs_sources')), list);
  const stage = h('div', 'live-stage');
  const viewer = createViewer({
    live: true,
    showSource: !picked,
    filter: { ...filterFromParams(params), source: picked },
    emptyText: t('live_waiting'),
    onFilter: (filter) => {
      params = { ...params, q: undefined, stream: undefined, level: undefined, ...paramsFromFilter(filter) };
      ctx.setParams(params);
    },
    onDownload: () => {
      if (!picked) return;
      window.location.assign('/api/runs/' + encodeURIComponent(runId) + '/logs/' + encodeURIComponent(picked) + '/download');
    },
  });
  const lane = mountHunterLane(stage, ctx);
  add(stage, viewer.el);
  add(layout, side, stage);
  add(root, layout);

  // The session is gone (the server restarted): say so once and offer a reload, instead of
  // reconnecting forever.
  function showExpired() {
    if (expired) return;
    expired = true;
    if (es) es.close();
    window.clearTimeout(retry);
    const box = notice('error', t('session_expired'), t('session_expired_hint'),
      button(t('live_reload'), { cls: 'btn primary', onClick: () => window.location.reload() }));
    root.insertBefore(box, layout);
    paintStatus();
  }

  // A finished run does not hold the tab: when a new scan starts, the tab follows it.
  function watchNewer() {
    if (watching || expired) return;
    watching = true;
    timers.push(window.setInterval(async () => {
      if (document.hidden || expired) return;
      try {
        const next = newerRun(await ctx.api('GET', '/api/live'), runId);
        if (next) ctx.followRun(next);
      } catch (e) {
        if (isExpired(e)) showExpired();
      }
    }, 2000));
  }

  function totalLines() {
    return sources.reduce((n, s) => n + s.lines, 0);
  }

  function paintStatus() {
    const now = Date.now();
    let key = 'live_connected';
    let cls = 'ok';
    if (expired) {
      key = 'live_expired';
      cls = 'bad';
    } else if (ended) {
      key = endKey(live.state);
      cls = live.state === 'done' ? 'ok' : 'bad';
    } else if (!connected) {
      key = 'live_reconnecting';
      cls = 'warn';
    }
    stateChip.className = 'live-chip ' + cls;
    stateChip.textContent = t(key);
    // a finished run or a gone session is not "in progress": show the bare kind
    kindText.textContent = ended || expired ? (live.kind || 'scan') : t('live_kind', { kind: live.kind || 'scan' });
    const stop = ended && live.updated ? Date.parse(live.updated) : now;
    clockText.textContent = live.started ? t('live_elapsed', { time: elapsed(live.started, stop) }) : '';
    totalText.textContent = t('count_lines', { n: groupDigits(totalLines()) });
  }

  function paintTimeline() {
    clear(timelineBox);
    add(timelineBox, h('h2', 'card-title', t('live_timeline')));
    const bars = timelineBars(sources, ended && live.updated ? Date.parse(live.updated) : Date.now());
    add(timelineBox, timelineSvg(bars, (source) => pickSource(source)));
  }

  function paintList() {
    clear(list);
    const all = h('button', 'src-row' + (picked ? '' : ' current'));
    all.type = 'button';
    all.setAttribute('role', 'option');
    all.setAttribute('aria-selected', picked ? 'false' : 'true');
    all.tabIndex = picked ? -1 : 0;
    all.dataset.source = '';
    add(all, h('i', 'src-dot'), add(h('span', 'src-text'),
      add(h('span', 'src-top'), h('span', 'src-name', t('live_all'))),
      h('span', 'src-meta muted', t('source_lines', { n: groupDigits(totalLines()) }))));
    all.addEventListener('click', () => pickSource(''));
    add(list, all);
    const running = !ended;
    for (const src of sources) {
      const row = sourceRow(src, picked, pickSource, running);
      const meta = row.querySelector('.src-meta');
      const clock = src.started ? elapsed(src.started, src.status === 'running' && running ? Date.now() : Date.parse(src.ended || '') || Date.now()) : '';
      meta.textContent = [t('source_lines', { n: groupDigits(src.lines) }), formatBytes(src.bytes), clock]
        .filter(Boolean).join(' · ');
      add(list, row);
    }
  }

  function pickSource(name) {
    picked = name || '';
    params = { ...params, source: picked || undefined };
    ctx.setParams(params);
    viewer.setShowSource(!picked);
    viewer.setFilter({ ...viewer.filter, source: picked });
    paintList();
  }

  function repaintSoon() {
    if (listTimer) return;
    listTimer = window.setTimeout(() => {
      listTimer = null;
      paintList();
      paintStatus();
    }, 400);
  }

  // ---- loading and streaming -----------------------------------------------------------------------------
  async function loadTails() {
    for (const src of sources) {
      try {
        const page = await ctx.api('GET', '/api/runs/' + encodeURIComponent(runId) + '/logs/'
          + encodeURIComponent(src.source) + '?tail=' + TAIL_LINES);
        remember(page);
        viewer.addBatch(page);
        lane.add(page.lines);
      } catch (e) {
        if (isExpired(e)) {
          showExpired();
          return false;
        }
      }
    }
    return true;
  }

  function remember(batch) {
    if (batch.next > (cursors[batch.source] || 0)) cursors[batch.source] = batch.next;
  }

  function onLines(ev) {
    const batch = JSON.parse(ev.data);
    remember(batch);
    viewer.addBatch(batch);
    lane.add(batch.lines);
    countBatch(sources, batch);
    repaintSoon();
  }

  function open() {
    if (ended) return;
    es = new EventSource(streamPath(runId, SOURCES.map((n) => n + ':' + (cursors[n] || 0)).join(',')));
    es.addEventListener('open', () => {
      connected = true;
      attempt = 0;
      paintStatus();
    });
    es.addEventListener('lines', onLines);
    es.addEventListener('status', (ev) => {
      const d = JSON.parse(ev.data);
      touchSource(sources, d.source, { status: d.status });
      repaintSoon();
    });
    es.addEventListener('live', (ev) => {
      const d = JSON.parse(ev.data);
      live = { ...live, state: d.state, updated: d.updated };
    });
    es.addEventListener('reset', (ev) => {
      const d = JSON.parse(ev.data);
      viewer.reset(d.source);
      cursors[d.source] = 0;
      touchSource(sources, d.source, { lines: 0 });
      repaintSoon();
    });
    es.addEventListener('end', async (ev) => {
      const d = JSON.parse(ev.data);
      live = { ...live, state: d.state };
      ended = true;
      es.close();
      await refreshList();
      paintStatus();
      paintTimeline();
      paintList();
      watchNewer();
    });
    es.addEventListener('error', async () => {
      if (ended || expired) return;
      es.close();
      connected = false;
      paintStatus();
      // an EventSource does not say why it failed: a plain request tells a restarted server (401)
      // from a network that is only down
      try {
        await ctx.api('GET', '/api/live');
      } catch (e) {
        if (isExpired(e)) {
          showExpired();
          return;
        }
      }
      if (ended || expired) return;
      retry = window.setTimeout(open, backoff(attempt));
      attempt += 1;
    });
  }

  async function refreshList() {
    try {
      const fresh = await ctx.api('GET', '/api/runs/' + encodeURIComponent(runId) + '/logs');
      for (const row of fresh.sources) {
        const mine = sources.find((s) => s.source === row.source);
        if (mine) Object.assign(mine, row);
        else sources.push({ ...row });
      }
    } catch (e) {
      // the stream already told the end; the list keeps its counts
    }
  }

  paintStatus();
  paintTimeline();
  paintList();
  listboxKeys(list, pickSource);
  timers.push(window.setInterval(() => {
    paintStatus();
    if (!ended) {
      paintTimeline();
      paintList();
    }
  }, 1000));
  loadTails().then((ok) => {
    if (ok) open();
  });
  if (isEnd(live.state)) watchNewer();
  ctx.onLeave(() => {
    ended = true;
    if (es) es.close();
    window.clearTimeout(retry);
    window.clearTimeout(listTimer);
    for (const timer of timers) window.clearInterval(timer);
  });
}
