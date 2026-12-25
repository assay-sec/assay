// The dashboard controller (web-mode S1, S2; web-ux S1; web-redesign S1): it loads the strings and
// the runs, builds the shell (shell.js), follows the hash routes (router.js) and draws the view
// each route names. No build step: the files are served as ES modules by assay.web.app. Every text
// goes in with textContent, never as HTML. The assistant (chat.js) registers a panel with
// `registerPanel` and receives the context chips through `onContext`.
import { add, button, clear, h, notice, skeleton } from './dom.js';
import { loadStrings, serverText, t } from './i18n.js';
import { renderFindingPage } from './finding-page.js';
import { renderFindings } from './findings.js';
import { renderLive, renderIdle } from './live-view.js';
import { renderLogs } from './logs-view.js';
import { renderOverview } from './overview.js';
import { closeDialog, dialogOpen, openHelp, openPalette } from './palette.js';
import { buildHash, loadPhase, parseHash, resolveRun } from './router.js';
import { findingMatches, rowsFromReport } from './table-model.js';
import { BADGE_POLL_MS, badgeFrom, liveNavParams, shouldPoll } from './live-model.js';
import { renderHunt } from './hunt-view.js';
import { renderFixes } from './fixes-view.js';
import { findingIdsOf, renderAttackMap } from './attackmap-view.js';
import { renderHistory } from './history-view.js';
import { renderAlerts } from './alerts-view.js';
import { renderWall } from './wall-view.js';
import { renderRuns } from './runs-view.js';
import { createConsole } from './console.js';
import { renderInvestigate } from './investigate-view.js';
import { suggestionKeys } from './chat-empty.js';
import { createShell } from './shell.js';
import {
  escapeTarget, handleShortcut, newShortcutState, NAV_ITEMS, runPickerLabel,
} from './shell-model.js';

const state = { runs: [], target: '', lang: 'en', current: null, view: 'overview', params: {} };
const panels = [];
const ui = {};
const contextHandlers = [];
const dropHandlers = [];
let leaveHooks = []; // what the open view undoes when it is left (a quiet chip, a key listener)
let listMemory = null; // the list the finding page came from: { view, params, scrollTop, active }
const reports = new Map(); // run id -> promise of the report data
const rowCache = new Map(); // run id -> the flat finding rows of its report (palette, table)
let renderSeq = 0;
let routed = false;
let restoreList = null; // the scroll position to put back when the list is drawn again

// The 💬 buttons of the findings call `askAbout`; the assistant subscribes with `onContext`.
export function onContext(handler) {
  contextHandlers.push(handler);
}

// `quiet` attaches the chip without opening the assistant or moving the focus (the finding page).
export function askAbout(chip, opts) {
  const options = opts || {};
  if (!options.quiet && ui.openChat) ui.openChat();
  for (const handler of contextHandlers) handler(chip, options);
}

// The assistant removes a chip the finding page attached, unless the user kept it or sent it.
export function onContextDrop(handler) {
  dropHandlers.push(handler);
}

function dropContext(chip) {
  for (const handler of dropHandlers) handler(chip);
}

function onLeave(fn) {
  leaveHooks.push(fn);
}

function focusAssistant() {
  if (ui.openChat) ui.openChat();
  const box = document.querySelector('.chat-form textarea');
  if (box) box.focus();
}

function overlayOpen() {
  return dialogOpen() || ui.navOpen() || ui.chatDrawerOpen() || ui.console.isOpen();
}

export function registerPanel(factory) {
  panels.push(factory);
  if (state.current && ui.chatCol) factory(ui, state); // registered after the first run opened
}

export async function api(method, path, body, signal) {
  const init = { method, headers: {}, credentials: 'same-origin' };
  if (signal) init.signal = signal;
  if (body !== undefined) {
    init.headers['Content-Type'] = 'application/json';
    init.body = JSON.stringify(body);
  }
  const res = await fetch(path, init);
  let data = null;
  try {
    data = await res.json();
  } catch (e) {
    data = null;
  }
  if (!res.ok) {
    const raw = (data && data.error) || res.status + ' ' + res.statusText;
    const err = new Error(serverText(raw));
    err.raw = raw;
    err.status = res.status;
    err.data = data;
    throw err;
  }
  return data;
}

// Server-sent events of a task; resolves with the `done` payload.
export function follow(taskId, onEvent) {
  return new Promise((resolve) => {
    const source = new EventSource('/api/scans/' + encodeURIComponent(taskId) + '/events');
    for (const name of ['tool', 'log', 'error', 'done']) {
      source.addEventListener(name, (ev) => {
        let data = {};
        try {
          data = JSON.parse(ev.data);
        } catch (e) {
          data = {};
        }
        onEvent(name, data);
        if (name === 'done') {
          source.close();
          resolve(data);
        }
      });
    }
    source.addEventListener('error', () => {
      source.close();
      resolve({ exit_code: null });
    });
  });
}

function status(text, isError) {
  clear(ui.status);
  if (text) add(ui.status, h('p', isError ? 'error' : 'muted', text));
}

// ---- data ------------------------------------------------------------------------------------

async function loadRuns() {
  const data = await api('GET', '/api/runs');
  state.runs = data.runs;
  state.target = data.target;
}

function getReport(id) {
  if (!reports.has(id)) {
    const p = api('GET', '/api/runs/' + encodeURIComponent(id) + '?lang=' + encodeURIComponent(state.lang))
      .then((view) => {
        rowCache.set(id, rowsFromReport(view.data));
        return view.data;
      });
    p.catch(() => reports.delete(id));
    reports.set(id, p);
  }
  return reports.get(id);
}

// finding counts per kind of a run, `rejected` left out (criterion 47)
function liveKinds(data) {
  const counts = {};
  for (const g of data.groups) {
    for (const o of g.occurrences.concat(g.extra)) {
      if (o.state !== 'rejected') counts[g.kind] = (counts[g.kind] || 0) + 1;
    }
  }
  return counts;
}

// ---- navigation ------------------------------------------------------------------------------

function go(view, params) {
  const next = Object.assign({}, params || {});
  if (state.params.run && next.run === undefined) next.run = state.params.run;
  const id = view === 'finding' ? next.id : null;
  delete next.id;
  location.hash = buildHash(view, id, next);
}

// "Back to findings": the list the page was opened from, with its filters and scroll position.
function backToList() {
  const memory = listMemory;
  const params = Object.assign({}, memory ? memory.params : {});
  if (state.params.run) params.run = state.params.run;
  go(memory ? memory.view : 'findings', params);
  if (memory) restoreList = memory;
}

function pickRun(id) {
  const params = Object.assign({}, state.params, { run: id });
  location.hash = buildHash(state.view, state.id || null, params);
}

function openLatest() {
  const params = Object.assign({}, state.params);
  delete params.run;
  location.hash = buildHash(state.view, state.id || null, params);
}

function currentRun() {
  return state.runs.find((r) => r.id === state.current) || null;
}

// ---- tasks (scans, triage, fix guides) ----------------------------------------------------------

function logLine(name, data) {
  let line = name;
  if (data.name) line += ' ' + data.name;
  if (data.status) line += ' ' + data.status;
  if (data.text) line += ': ' + data.text;
  if (data.message) line += ': ' + data.message;
  if (data.exit_code !== undefined) line += ' exit ' + data.exit_code;
  ui.log.textContent += line + '\n';
  ui.log.hidden = false;
}

async function finishTask(done) {
  await loadRuns();
  ui.setRuns(state.runs, state.current);
  if (done.run_id && done.run_id !== state.current) pickRun(done.run_id);
  else await reloadReport();
}

// A task the assistant's button started (a fix guide, a new scan): its progress in the log above the
// view, then the result in place. A new run replaces the open one; the same run only has its view
// drawn again, so the conversation beside it stays as it is.
export async function trackTask(taskId) {
  clear(ui.status);
  ui.log.textContent = '';
  const done = await follow(taskId, logLine);
  await finishTask(done);
}

async function runTask(path, body) {
  clear(ui.status);
  ui.log.textContent = '';
  try {
    const task = await api('POST', path, body);
    add(ui.status, button(t('live_watch'), { cls: 'btn small', icon: 'activity', onClick: () => go('live', {}) }));
    const done = await follow(task.id, logLine);
    await finishTask(done);
  } catch (e) {
    if (e.status === 409 && e.data) status(t('task_busy', { message: e.message, id: e.data.task_id }), true);
    else status(e.message, true);
  }
}

// The open run's view again (a note was saved by the assistant's button).
export async function reloadReport() {
  if (state.current) reports.delete(state.current);
  await draw();
}

export function closeChatDrawer() {
  if (ui.closeChatDrawer) ui.closeChatDrawer();
}

export function collapseAssistant() {
  if (ui.collapseChat) ui.collapseChat();
}

// ---- drawing a route -----------------------------------------------------------------------------

// The hooks of the report view (report.html shares it): the 💬 buttons. The note editor moved to
// the finding page (web-redesign S4).
function occurrenceActions(o, kind) {
  const row = h('div', 'occ-actions');
  add(row, askButton(t('ask_finding'), {
    kind: 'finding', id: o.id, title: o.title, severity: o.severity, fkind: kind,
  }));
  return row;
}

function groupAction(g) {
  return askButton(t('ask_group'), { kind: 'group', id: g.key, title: g.title });
}

function askButton(label, chip) {
  const b = h('button', 'ask', '💬');
  b.type = 'button';
  b.title = label;
  b.setAttribute('aria-label', label);
  b.addEventListener('click', (ev) => {
    ev.preventDefault();
    ev.stopPropagation();
    askAbout(chip);
  });
  return b;
}

function viewContext(extra) {
  return Object.assign({
    el: ui.view, view: state.view, id: state.id, run: currentRun(), runs: state.runs,
    current: state.current, lang: state.lang, params: state.params, api, go, openRun: pickRun, runTask,
    hooks: { occurrence: occurrenceActions, group: groupAction },
    ask: askAbout, setParams, follow, afterTask: finishTask, back: backToList, onLeave,
    chip: { attach: (chip) => askAbout(chip, { quiet: true }), drop: dropContext },
    focusAssistant, overlayOpen, redraw: () => draw(), followRun,
  }, extra);
}

// The table keeps its filters in the hash without a navigation (history.replaceState).
function setParams(params) {
  state.params = params;
  history.replaceState(null, '', buildHash(state.view, state.id || null, params));
}

// The previous run's diff for the `change=` filter (criterion 51).
async function loadChange() {
  const change = { previous: null, diff: null, error: null };
  const index = state.runs.findIndex((r) => r.id === state.current);
  const previous = state.runs[index + 1];
  if (!previous) return change;
  change.previous = previous.id;
  try {
    change.diff = await api('GET', '/api/runs/' + encodeURIComponent(state.current)
      + '/diff/' + encodeURIComponent(previous.id));
  } catch (e) {
    change.error = e.message;
  }
  return change;
}

function showError(error, retry, expired) {
  clear(ui.view);
  const action = expired ? null : button(t('retry'), { cls: 'btn primary', onClick: retry });
  add(ui.view, notice('error', expired ? t('session_expired') : t('load_failed'),
    expired ? t('session_expired_hint') : error.message, action));
}

// Runs `load` for the view with the skeleton, expired and retry states (criterion 14), then `paint`.
async function guarded(load, paint) {
  const seq = ++renderSeq;
  const stale = () => seq !== renderSeq;
  await loadPhase(load, {
    skeleton: () => {
      if (stale()) return;
      clear(ui.view);
      add(ui.view, skeleton());
    },
    ready: (data) => {
      if (stale()) return;
      clear(ui.view);
      paint(data);
    },
    expired: (err) => {
      if (!stale()) showError(err, null, true);
    },
    failed: (err) => {
      if (!stale()) showError(err, () => guarded(load, paint), false);
    },
  });
}

// The Logs view works on any run folder, also one that has no findings.json yet (a scan in progress).
async function drawLogs() {
  const runId = state.params.run || state.current;
  if (!runId) {
    add(ui.view, notice('info', t('no_runs_yet'), '', null));
    return;
  }
  await guarded(async () => {
    try {
      return await api('GET', '/api/runs/' + encodeURIComponent(runId) + '/logs');
    } catch (e) {
      if (e.status === 404) return { missing: true };
      throw e;
    }
  }, (data) => renderLogs(viewContext({ runId, data })));
}

// The Live view follows the run in progress (also one started by the CLI), or the run the hash names.
async function drawLive() {
  await guarded(async () => {
    const live = await api('GET', '/api/live');
    const runId = state.params.run || (live && live.run);
    if (!runId) return { idle: true };
    try {
      const data = await api('GET', '/api/runs/' + encodeURIComponent(runId) + '/logs');
      return { runId, live, data };
    } catch (e) {
      if (e.status === 404) return { idle: true };
      throw e;
    }
  }, (loaded) => {
    if (loaded.idle) renderIdle(viewContext());
    else renderLive(viewContext(loaded));
  });
}

// The Live tab switches to a run that just started (it keeps no source or search of the old one).
function followRun(runId) {
  location.hash = buildHash('live', null, { run: runId });
}

// A click on the Live nav item looks again: a scan in progress replaces the run the hash names, and
// when the hash does not change (the same run) the view is drawn again by hand.
async function openLive() {
  let live = null;
  try {
    live = await api('GET', '/api/live');
  } catch (e) {
    // the view's own load reports a session that is gone
  }
  const before = location.hash;
  location.hash = buildHash('live', null, liveNavParams(state.params, live));
  if (location.hash === before) draw();
}

// The navigation badge: asks `/api/live` every 3 s, and not while the browser tab is hidden.
let badgeTimer = null;
async function pollLive() {
  if (!shouldPoll(document.hidden)) return;
  try {
    ui.setLive(badgeFrom(await api('GET', '/api/live')).on);
  } catch (e) {
    ui.setLive(false);
    if (e.status === 401) window.clearInterval(badgeTimer); // the session is gone: stop asking
  }
}

function startLivePolling() {
  pollLive();
  badgeTimer = window.setInterval(pollLive, BADGE_POLL_MS);
  document.addEventListener('visibilitychange', () => {
    if (!document.hidden) pollLive();
  });
}

async function draw() {
  for (const undo of leaveHooks) undo();
  leaveHooks = [];
  clear(ui.view);
  ui.view.classList.remove('view-fill', 'view-wide');
  if (state.view === 'logs') {
    await drawLogs();
    return;
  }
  if (state.view === 'live') {
    await drawLive();
    return;
  }
  if (state.view === 'hunt') {
    await guarded(() => api('GET', '/api/hunt/runs'), (data) => renderHunt(viewContext({ data })));
    return;
  }
  if (state.view === 'alerts' && state.id === 'wall') {
    // the wall covers the window by itself (no shell chrome); leaving removes it and its timers
    renderWall({ api, onLeave, aside: (on) => ui.hidePaths(on), exit: () => { location.hash = '#/alerts'; } });
    return;
  }
  if (state.view === 'alerts') {
    await guarded(() => api('GET', '/api/alerts'), (alerts) => renderAlerts(viewContext({ alerts })));
    return;
  }
  if (state.view === 'history') {
    await guarded(() => api('GET', '/api/history'), (history) => renderHistory(viewContext({ history })));
    return;
  }
  const run = currentRun();
  if (state.status === 'empty') {
    add(ui.view, notice('info', t('no_runs_yet'), '', null));
    renderRuns(viewContext({ runs: [], current: null }));
    return;
  }
  if (state.status === 'missing') {
    add(ui.view, notice('info', t('run_not_found'), '',
      button(t('open_latest'), { cls: 'btn primary', onClick: openLatest })));
    return;
  }
  const view = state.view;
  if (view === 'overview') {
    await guarded(async () => {
      const base = '/api/runs/' + encodeURIComponent(run.id);
      const soft = (p) => p.catch(() => null); // a panel whose data failed is left out
      const [overview, report, fixes, attack, trends] = await Promise.all([
        api('GET', base + '/overview'), soft(getReport(run.id)), soft(api('GET', base + '/fixes')),
        soft(api('GET', base + '/attack')), soft(api('GET', '/api/trends')),
      ]);
      return { overview, rows: report ? rowCache.get(run.id) || null : null, fixes, attack, trends };
    }, (loaded) => renderOverview(viewContext(loaded)));
  } else if (view === 'fixes') {
    await guarded(
      () => api('GET', '/api/runs/' + encodeURIComponent(run.id) + '/fixes'),
      (data) => renderFixes(viewContext({ data })),
    );
  } else if (view === 'attack') {
    await guarded(
      () => api('GET', '/api/runs/' + encodeURIComponent(run.id) + '/attack'),
      (data) => renderAttackMap(viewContext({ data })),
    );
  } else if (view === 'investigate') {
    await guarded(() => getReport(run.id), () => renderInvestigate(viewContext({
      rows: rowCache.get(run.id) || [], chatCol: ui.chatCol,
      parkChat: () => ui.layout.appendChild(ui.chatCol),
    })));
  } else if (view === 'runs') {
    renderRuns(viewContext());
  } else if (view === 'finding') {
    await guarded(async () => {
      const data = await getReport(run.id);
      const path = '/api/runs/' + encodeURIComponent(run.id) + '/findings/' + encodeURIComponent(state.id);
      const fixes = await api('GET', '/api/runs/' + encodeURIComponent(run.id) + '/fixes').then((r) => r.items || null).catch(() => null);
      try {
        return { data, detail: await api('GET', path), missing: null, fixes };
      } catch (e) {
        if (e.status === 404) return { data, detail: null, missing: e.data || {} };
        throw e;
      }
    }, (loaded) => renderFindingPage(viewContext(loaded)));
  } else {
    await guarded(async () => {
      const data = await getReport(run.id);
      const change = state.params.change ? await loadChange() : null;
      // the ATT&CK matrix (technique and tactic columns and filters) and the history (first seen)
      // only enrich the list: a failure leaves their cells empty
      const base = '/api/runs/' + encodeURIComponent(run.id);
      const [attack, history] = await Promise.all([
        api('GET', base + '/attack').catch(() => null), api('GET', '/api/history').catch(() => null),
      ]);
      let technique = null; // attack-map: the findings of one ATT&CK technique
      if (state.params.technique) {
        technique = { id: state.params.technique, ids: findingIdsOf(attack, state.params.technique) };
      }
      return { data, change, technique, attack, history };
    }, ({ data, change, technique, attack, history }) => {
      renderFindings(viewContext({ data, change, technique, attack, history }));
      const scroller = ui.view.querySelector('.tbl-scroll');
      if (restoreList && restoreList.view === view && scroller) scroller.scrollTop = restoreList.scrollTop;
      restoreList = null;
    });
  }
  badges(run);
}

// the navigation counts of the open run, from the report data (rejected left out)
function badges(run) {
  if (!run) {
    ui.setBadges(null);
    return;
  }
  getReport(run.id).then((data) => {
    if (state.current === run.id) ui.setBadges(liveKinds(data));
  }).catch(() => ui.setBadges(null));
}

// The list the user leaves for a finding page, to come back to it as it was.
function rememberList(next) {
  const scroller = ui.view.querySelector('.tbl-scroll');
  const isList = state.view === 'findings' || NAV_ITEMS.some((i) => i.id === state.view && i.kinds);
  if (next === 'finding' && isList) {
    listMemory = { view: state.view, params: state.params, scrollTop: scroller ? scroller.scrollTop : 0 };
  } else if (next !== 'finding') {
    listMemory = null;
  }
}

async function route() {
  const parsed = parseHash(location.hash);
  if (routed) rememberList(parsed.view);
  const resolved = resolveRun(state.runs, parsed.params.run);
  state.view = parsed.view;
  state.id = parsed.id;
  state.params = parsed.params;
  state.status = resolved.state;
  const run = resolved.run;
  const changed = (run ? run.id : null) !== state.current;
  state.current = run ? run.id : null;
  ui.setActive(state.view);
  ui.setRuns(state.runs, state.current);
  ui.setTarget(state.target, run ? run.commit : null);
  if (changed) {
    ui.setBadges(null);
    if (run) for (const panel of panels) panel(ui, state);
  }
  await draw();
  if (routed) ui.main.scrollTop = 0;
  routed = true;
}

// ---- keyboard, palette ---------------------------------------------------------------------------

function paletteContext() {
  const actions = NAV_ITEMS.map((item) => ({
    id: 'go:' + item.id, label: t('go_to', { name: t(item.label) }), icon: item.icon,
  }));
  actions.push(
    { id: 'theme', label: t('act_theme'), icon: 'sun' },
    { id: 'assistant', label: t('act_assistant'), icon: 'chat' },
    { id: 'scan', label: t('act_new_scan'), icon: 'plus' },
  );
  const runs = state.runs.map((r) => {
    const hint = runPickerLabel(r);
    return { id: r.id, label: r.id, hint, search: r.id + ' ' + hint, icon: 'runs' };
  });
  const rows = rowCache.get(state.current) || [];
  const asks = suggestionKeys(state.view).map((key) => ({ id: 'ask:' + key, label: t(key), text: t(key), icon: 'sparkle' }));
  return {
    actions,
    asks,
    onAsk: (text) => {
      ui.openChat();
      if (ui.ask) ui.ask(text);
    },
    runs,
    findings: (query) => findingMatches(rows, query).map((r) => ({
      id: r.id, label: r.title, hint: r.where, icon: 'findings',
    })),
    onFinding: (id) => go('finding', { id }),
    onAction: (id) => {
      if (id.startsWith('go:')) go(id.slice(3), {});
      else if (id === 'theme') ui.toggleTheme();
      else if (id === 'assistant') ui.toggleChat();
      else if (id === 'scan') {
        go('runs', {});
        setTimeout(() => {
          const form = document.getElementById('scan-form');
          if (form) form.scrollIntoView({ block: 'start' });
        }, 0);
      }
    },
    onRun: pickRun,
  };
}

function inField(target) {
  if (!target || !target.tagName) return false;
  const tag = target.tagName.toLowerCase();
  return tag === 'input' || tag === 'textarea' || tag === 'select' || target.isContentEditable === true;
}

const shortcuts = newShortcutState();

function onKey(ev) {
  const action = handleShortcut(shortcuts, {
    key: ev.key, ctrlKey: ev.ctrlKey, metaKey: ev.metaKey, altKey: ev.altKey, field: inField(ev.target),
  }, Date.now());
  if (!action) return;
  if (dialogOpen() && action !== 'palette') return;
  switch (action) {
    case 'palette':
      ev.preventDefault();
      if (dialogOpen()) closeDialog();
      else if (state.runs) openPalette(paletteContext());
      break;
    case 'help':
      ev.preventDefault();
      openHelp();
      break;
    case 'escape':
      switch (escapeTarget({ nav: ui.navOpen(), drawer: ui.chatDrawerOpen(), console: ui.console.isOpen() })) {
        case 'nav': ui.closeNav(); break;
        case 'drawer': ui.closeChatDrawer(); break;
        case 'console': ui.console.toggle(false); break;
        default: return;
      }
      ev.stopImmediatePropagation(); // what Esc closed is not also a "back" on the finding page
      break;
    case 'go-overview': go('overview', {}); break;
    case 'go-findings': go('findings', {}); break;
    case 'go-runs': go('runs', {}); break;
    case 'toggle-chat': ui.toggleChat(); break;
    case 'focus-search': {
      const box = ui.view.querySelector('input[type=search], .search-input');
      if (box) {
        ev.preventDefault();
        box.focus();
      }
      break;
    }
    default:
      // rows are the table's business: it listens for this event (slice S3)
      document.dispatchEvent(new CustomEvent('assay:row', { detail: action }));
  }
}

async function start() {
  state.lang = await loadStrings();
  document.documentElement.lang = state.lang;
  document.title = t('app_title');
  Object.assign(ui, createShell(document.getElementById('root'), {
    navigate: (view) => (view === 'live' ? openLive() : go(view, {})),
    pickRun,
    openPalette: () => openPalette(paletteContext()),
    openHelp,
  }));
  ui.console = createConsole({
    rows: () => rowCache.get(state.current) || [],
    ask: (text) => (ui.ask ? ui.ask(text) : false),
    openFinding: (id) => go('finding', { id }),
    openLogs: () => go('logs', {}),
    log: ui.log,
  });
  ui.layout.appendChild(ui.console.el);
  document.addEventListener('assay:answer', (ev) => ui.console.answer(String(ev.detail.text || '')));
  document.addEventListener('keydown', onKey);
  window.addEventListener('hashchange', () => { route(); });
  try {
    await loadRuns();
  } catch (e) {
    if (e.status === 401) showError(e, null, true);
    else showError(e, () => location.reload(), false);
    return;
  }
  startLivePolling();
  await route();
}

start();
