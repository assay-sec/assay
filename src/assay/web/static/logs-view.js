// The Logs view (live-logs S2, criteria 20-31): the sources of one run on the left, the viewer of
// the open source on the right. Every text goes in with textContent. The page of a source loads
// 1 000 lines at a time and shows the first as soon as it arrives.
// ctx: { el, runId, params, api, setParams(params), onLeave(fn), go(view, params) }
import { add, h, notice } from './dom.js';
import { t } from './i18n.js';
import { createViewer } from './log-viewer.js';
import {
  duration, filterFromParams, formatBytes, groupDigits, pickSource, paramsFromFilter, PAGE,
} from './logs-model.js';
import { viewHeader } from './overview.js';

// One row of the list of sources. `onPick(name)` opens it.
export function sourceRow(src, current, onPick, live) {
  const b = h('button', 'src-row status-' + src.status + (src.source === current ? ' current' : ''));
  b.type = 'button';
  b.setAttribute('role', 'option');
  b.setAttribute('aria-selected', src.source === current ? 'true' : 'false');
  b.tabIndex = src.source === current ? 0 : -1;
  b.dataset.source = src.source;
  const dot = h('i', 'src-dot' + (src.status === 'running' ? ' pulse' : ''));
  const name = h('span', 'src-name', src.source);
  const state = h('span', 'src-state', t('status_' + src.status));
  const meta = h('span', 'src-meta muted');
  const parts = [t('source_lines', { n: groupDigits(src.lines) }), formatBytes(src.bytes)];
  const took = live ? '' : duration(src.started, src.ended);
  if (took) parts.push(took);
  meta.textContent = parts.join(' · ');
  add(b, dot, add(h('span', 'src-text'), add(h('span', 'src-top'), name, state), meta));
  b.addEventListener('click', () => onPick(src.source));
  return b;
}

// Arrow keys, Home and End move between the options of a listbox.
export function listboxKeys(box, onPick) {
  box.addEventListener('keydown', (ev) => {
    const items = Array.from(box.querySelectorAll('[role=option]'));
    const at = items.indexOf(document.activeElement);
    let next = -1;
    if (ev.key === 'ArrowDown') next = Math.min(items.length - 1, at + 1);
    else if (ev.key === 'ArrowUp') next = Math.max(0, at - 1);
    else if (ev.key === 'Home') next = 0;
    else if (ev.key === 'End') next = items.length - 1;
    if (next < 0) return;
    ev.preventDefault();
    items[next].focus();
    onPick(items[next].dataset.source);
  });
}

export function renderLogs(ctx) {
  const root = ctx.el;
  root.classList.add('view-fill', 'view-wide');
  add(root, viewHeader(t('logs_title'), t('logs_hint')));
  const data = ctx.data;
  if (data.missing) {
    add(root, notice('info', t('logs_run_missing'), ''));
    return;
  }
  if (!data.sources.length) {
    add(root, notice('info', t('logs_none'), ''));
    return;
  }
  const layout = h('div', 'logs-layout');
  const side = h('div', 'logs-sources');
  const list = h('div', 'src-list');
  list.setAttribute('role', 'listbox');
  list.setAttribute('aria-label', t('logs_sources'));
  add(side, h('h2', 'side-title', t('logs_sources')), list);
  const runId = ctx.runId;
  let params = { ...ctx.params };
  let current = pickSource(data.sources, params.source);
  const running = !!(data.live && data.live.state === 'running');
  let token = 0;

  const viewer = createViewer({
    filter: filterFromParams(params),
    onFilter: (filter) => {
      params = { ...params, ...clearFilterParams(), ...paramsFromFilter(filter) };
      ctx.setParams(params);
    },
    onDownload: () => {
      window.location.assign(
        '/api/runs/' + encodeURIComponent(runId) + '/logs/' + encodeURIComponent(current) + '/download',
      );
    },
  });
  add(layout, side, viewer.el);
  add(root, layout);

  function paintList() {
    while (list.firstChild) list.removeChild(list.firstChild);
    for (const src of data.sources) add(list, sourceRow(src, current, pick, running));
  }

  async function load(source) {
    const mine = ++token;
    viewer.clear();
    viewer.setEmptyText('');
    const info = data.sources.find((s) => s.source === source);
    const total = info ? info.lines : 0;
    let from = 0;
    viewer.setProgress(t('logs_loading', { n: 0, total: groupDigits(total) }));
    for (;;) {
      let page;
      try {
        page = await ctx.api('GET', '/api/runs/' + encodeURIComponent(runId) + '/logs/'
          + encodeURIComponent(source) + '?from=' + from + '&limit=' + PAGE);
      } catch (e) {
        if (mine !== token) return;
        viewer.setProgress('');
        viewer.say(e.message);
        return;
      }
      if (mine !== token) return;
      viewer.addBatch(page);
      viewer.setProgress(page.eof ? '' : t('logs_loading', {
        n: groupDigits(viewer.count), total: groupDigits(total),
      }));
      if (page.eof || page.next === from) break;
      from = page.next;
    }
    if (mine !== token) return;
    viewer.setEmptyText(t('logs_empty_source'));
  }

  function pick(name) {
    if (name === current && token) return;
    current = name;
    params = { ...params, source: name };
    ctx.setParams(params);
    paintList();
    load(name);
  }

  paintList();
  listboxKeys(list, pick);
  params = { ...params, source: current };
  ctx.setParams(params);
  load(current);
  ctx.onLeave(() => { token += 1; });
}

function clearFilterParams() {
  return { q: undefined, stream: undefined, level: undefined };
}
