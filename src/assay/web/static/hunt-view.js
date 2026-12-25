// The Hunt view (hunt-view): what the AI hunter did in one run. A run picker, the header of the
// run, the task list and the timeline of the selected task. Read-only. Everything from the run
// folder (model text, commands, outputs, titles) is untrusted: it goes in with textContent only.
// While the run is `running` the view asks again every few seconds (the same polling as the Live
// badge, no new transport). ctx: { el, api, go, params, onLeave, runs: [{id}], data }
import { add, clear, h, notice } from './dom.js';
import { t } from './i18n.js';
import { viewHeader } from './overview.js';
import {
  collapse, costLabel, timelineKey, countRows, defaultRun, defaultTask, durationLabel, filterTasks, mergePage,
  REFRESH_MS, runStatus, shouldRefresh, taskStatus, timelinePath, usage,
} from './hunt-model.js';

function chip(status, text) {
  return h('span', 'hunt-chip hunt-' + status, text);
}

function pair(label, value) {
  const box = h('div', 'hunt-kv');
  add(box, h('span', 'muted', label), h('span', null, value));
  return box;
}

function header(run) {
  const hd = run.header || {};
  const box = h('section', 'hunt-header');
  const status = runStatus(run.status);
  const top = h('div', 'hunt-top');
  add(top, chip(status, t('hunt_run_' + status)));
  if (hd.exit_reason) add(top, h('span', 'hunt-reason', t('hunt_reason') + ': ' + hd.exit_reason));
  const unknown = t('hunt_unknown');
  add(box, top);
  const grid = h('div', 'hunt-grid');
  add(grid,
    pair(t('hunt_driver'), hd.driver || unknown),
    pair(t('hunt_model'), hd.model || unknown),
    pair(t('hunt_started'), hd.started || unknown),
    pair(t('hunt_ended'), hd.ended || (status === 'running' ? t('hunt_run_running') : unknown)),
    pair(t('hunt_steps'), usage(hd.steps, hd.max_steps, unknown)),
    pair(t('hunt_minutes'), usage(hd.minutes, hd.max_minutes, unknown)),
    pair(t('hunt_cost'), costLabel(hd.cost_usd, unknown)));
  add(box, grid);
  return box;
}

// `opened` holds the keys of the outputs the reader expanded, so a refresh keeps them open.
function outputBlock(label, text, cls, opened, key) {
  const box = h('div', 'hunt-out ' + cls);
  const pre = h('pre', 'hunt-pre');
  const parts = collapse(text);
  let open = Boolean(parts.hidden && opened && opened.has(key));
  pre.textContent = open ? text : parts.head;
  add(box, h('div', 'muted hunt-streamname', label), pre);
  if (parts.hidden) {
    const more = h('button', 'btn small', open ? t('hunt_collapse') : t('hunt_show_all', { n: parts.hidden }));
    more.type = 'button';
    more.addEventListener('click', () => {
      open = !open;
      if (opened) { if (open) opened.add(key); else opened.delete(key); }
      pre.textContent = open ? text : parts.head;
      more.textContent = open ? t('hunt_collapse') : t('hunt_show_all', { n: parts.hidden });
    });
    add(box, more);
  }
  return box;
}

function eventNode(ev, ctx, runId, opened, index) {
  const row = h('div', 'hunt-ev hunt-ev-' + ev.kind);
  if (ev.kind === 'say') {
    add(row, h('div', 'muted hunt-evlabel', t('hunt_say')), h('p', 'hunt-say', ev.text));
  } else if (ev.kind === 'exec') {
    const head = h('div', 'hunt-evhead');
    add(head, h('span', 'muted hunt-evlabel', t('hunt_box')));
    if (ev.exit !== null && ev.exit !== undefined) {
      add(head, h('span', 'hunt-exit' + (ev.exit === 0 ? '' : ' bad'), t('hunt_exit', { n: ev.exit })));
    }
    if (ev.duration !== null && ev.duration !== undefined) add(head, h('span', 'muted', durationLabel(ev.duration)));
    if (!ev.done) add(head, h('span', 'muted', t('hunt_no_result')));
    add(row, head, h('pre', 'hunt-script', '$ ' + ev.command));
    if (ev.stdout) add(row, outputBlock('stdout', ev.stdout, 'out', opened, index + ':out'));
    if (ev.stderr) add(row, outputBlock('stderr', ev.stderr, 'err', opened, index + ':err'));
    if (ev.cut) add(row, h('div', 'muted', t('hunt_cut')));
  } else if (ev.kind === 'call') {
    add(row, h('div', 'muted hunt-evlabel', t('hunt_call') + ': ' + ev.name), h('pre', 'hunt-pre', ev.args));
  } else if (ev.kind === 'result') {
    add(row, h('div', 'muted hunt-evlabel', t('hunt_result') + ': ' + ev.name), outputBlock('', ev.text, 'out', opened, index + ':res'));
  } else if (ev.kind === 'candidate') {
    const v = ev.verdict;
    add(row, h('span', 'muted hunt-evlabel', t('hunt_candidate') + ' #' + (ev.number || '?') + ' ' + ev.id));
    add(row, chip(v === 'confirmed' ? 'finished' : v === 'discarded' ? 'interrupted' : 'planned',
      v === 'confirmed' ? t('hunter_confirmed') : v === 'discarded' ? t('hunter_not_confirmed') : t('hunter_pending')));
    if (ev.reason) add(row, h('span', 'muted', ' ' + ev.reason));
    if (ev.finding) {
      const link = h('button', 'btn small', t('hunt_open_finding') + ': ' + ev.finding.title);
      link.type = 'button';
      link.addEventListener('click', () => ctx.go('finding', { id: ev.finding.id, run: runId }));
      add(row, link);
    }
  } else {
    add(row, h('div', 'muted hunt-evlabel', ev.type || t('hunt_note')), h('span', null, ' ' + (ev.text || '')));
  }
  return row;
}

export function renderHunt(ctx) {
  const root = ctx.el;
  add(root, viewHeader(t('hunt_title'), t('hunt_hint')));
  const runs = (ctx.data && ctx.data.runs) || [];
  if (!runs.length) {
    add(root, notice('info', t('hunt_none'), t('hunt_none_hint'), null));
    return;
  }
  const runId = defaultRun(runs, ctx.params.run);
  const picker = h('select', 'hunt-picker');
  picker.setAttribute('aria-label', t('hunt_run_picker'));
  for (const r of runs) {
    const o = h('option', null, r.id);
    o.value = r.id;
    picker.appendChild(o);
  }
  picker.value = runId;
  picker.addEventListener('change', () => ctx.go('hunt', { run: picker.value, task: '' }));
  add(root, picker);
  const headBox = h('div');
  const body = h('div', 'hunt-body');
  const listBox = h('aside', 'hunt-tasks');
  const lineBox = h('section', 'hunt-timeline');
  add(body, listBox, lineBox);
  add(root, headBox, body);

  let timer = null;
  let selected = ctx.params.task || null;
  let statusFilter = '';
  let events = [];
  let last = null;
  let dead = false;
  const opened = new Set(); // outputs the reader expanded in the selected task
  let painted = ''; // what the timeline shows now: a refresh that brings nothing new does not repaint
  ctx.onLeave(() => { dead = true; window.clearTimeout(timer); });

  function paintList(run) {
    clear(listBox);
    const counts = h('div', 'hunt-counts');
    for (const c of countRows(run.counts)) {
      const b = h('button', 'hunt-count' + (statusFilter === c.status ? ' on' : ''));
      b.type = 'button';
      add(b, h('strong', null, c.n), h('span', null, ' ' + t('hunt_task_' + c.status)));
      b.addEventListener('click', () => { statusFilter = statusFilter === c.status ? '' : c.status; paintList(run); });
      add(counts, b);
    }
    add(listBox, counts);
    for (const task of filterTasks(run.tasks, statusFilter)) {
      const b = h('button', 'hunt-task' + (task.id === selected ? ' on' : ''));
      b.type = 'button';
      const st = taskStatus(task.status);
      add(b, chip(st, t('hunt_task_' + st)),
        h('span', 'hunt-tasktitle', (task.kind === 'free' ? t('hunt_free_task') : (task.class || task.kind || '') + ' ' + (task.title || ''))));
      if (task.outcome) add(b, h('span', 'muted hunt-outcome', task.outcome));
      if (task.detail) add(b, h('span', 'muted hunt-detail', task.detail));
      b.addEventListener('click', () => { selected = task.id; events = []; opened.clear(); paintList(run); loadTimeline(run, 0); });
      add(listBox, b);
    }
  }

  function paintTimeline(run) {
    clear(lineBox);
    if (!selected) {
      add(lineBox, h('p', 'muted', t('hunt_pick_task')));
      return;
    }
    const task = run.tasks.find((x) => x.id === selected);
    if (task && task.status === 'not_reached') add(lineBox, h('p', 'muted', t('hunt_not_reached')));
    if (task && task.findings && task.findings.length) {
      add(lineBox, h('p', 'muted', t('hunt_findings_added', { n: task.findings.length })));
    }
    if (!events.length) add(lineBox, h('p', 'muted', t('hunt_no_events')));
    events.forEach((ev, i) => add(lineBox, eventNode(ev, ctx, runId, opened, i)));
    if (last && last.next !== null) {
      const more = h('button', 'btn', t('hunt_more_events', { n: last.total - last.next }));
      more.type = 'button';
      more.addEventListener('click', () => loadTimeline(run, last.next));
      add(lineBox, more);
    }
  }

  async function loadTimeline(run, from) {
    if (!selected || dead) return;
    try {
      last = await ctx.api('GET', timelinePath(runId, selected, from));
      events = mergePage(events, last);
    } catch (e) {
      events = [];
      last = null;
    }
    const now = timelineKey(selected, events, last);
    if (now === painted) return;
    painted = now;
    paintTimeline(run);
  }

  async function load(first) {
    if (dead) return;
    if (!first && !shouldRefresh('running', document.hidden)) {
      timer = window.setTimeout(() => load(false), REFRESH_MS); // the tab is hidden: ask later
      return;
    }
    let run;
    try {
      run = await ctx.api('GET', '/api/runs/' + encodeURIComponent(runId) + '/hunt');
    } catch (e) {
      clear(headBox);
      add(headBox, notice('warn', t('hunt_load_failed'), '', null));
      return;
    }
    selected = defaultTask(run.tasks, selected);
    clear(headBox);
    add(headBox, header(run));
    paintList(run);
    // a refresh re-reads the last page so the events a running task added show up
    await loadTimeline(run, first || !last ? 0 : last.from);
    if (run.status === 'running') timer = window.setTimeout(() => load(false), REFRESH_MS);
  }
  load(true);
}
