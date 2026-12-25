// The hunter lane of the Live view (live-logs S4, criteria 49-51): four blocks (box commands with
// their outputs, tool calls, candidates, replays) and the progress of the engine, fed by the lines
// of the `hunter` source. Every text goes in with textContent; commands, outputs and arguments
// arrive masked from the server and stay plain text.
import { add, clear, h } from './dom.js';
import { t } from './i18n.js';
import { feed, newHunter } from './hunter-model.js';
import { prettyJson } from './logs-model.js';

function block(title) {
  const box = h('section', 'hl-block');
  const body = h('div', 'hl-body');
  add(box, add(h('div', 'hl-head'), h('span', null, title)), body);
  return { box, body };
}

function empty() {
  return h('div', 'hl-empty', t('hunter_none'));
}

// A line that is long JSON shows indented, with a button for the raw line; the choice survives the
// repaint (the lane is rebuilt every 250 ms).
function jsonOrText(raw, rawShown) {
  const pretty = prettyJson(raw);
  if (pretty === null) return null;
  const box = h('div', 'hl-jsonbox');
  const pre = h('pre', 'hl-json');
  const toggle = h('button', 'hl-raw');
  toggle.type = 'button';
  const show = () => {
    const raws = rawShown.has(raw);
    pre.textContent = raws ? raw : pretty;
    toggle.textContent = raws ? t('hunter_pretty') : t('hunter_raw');
  };
  toggle.addEventListener('click', () => {
    if (rawShown.has(raw)) rawShown.delete(raw);
    else rawShown.add(raw);
    show();
  });
  show();
  add(box, toggle, pre);
  return box;
}

export function mountHunterLane(parent) {
  const state = newHunter();
  const rawShown = new Set();
  const lane = h('div', 'hunter-lane');
  lane.hidden = true;
  const progress = h('div', 'hl-progress');
  const commands = block(t('hunter_box'));
  const calls = block(t('hunter_tools'));
  const candidates = block(t('hunter_candidates'));
  const replays = block(t('hunter_replays'));
  add(lane, progress, commands.box, calls.box, candidates.box, replays.box);
  add(parent, lane);
  let timer = null;

  function paint() {
    timer = null;
    clear(progress);
    if (state.progress) {
      const p = state.progress;
      add(progress, h('span', null, t('hunter_progress', {
        steps: p.steps, max_steps: p.maxSteps, minutes: p.minutes, max_minutes: p.maxMinutes,
      })));
      if (p.cost) add(progress, h('span', 'muted', p.cost));
    }
    if (state.caps) add(progress, h('span', 'hl-caps', t('hunter_caps') + ': ' + state.caps));
    progress.hidden = !progress.firstChild;
    clear(commands.body);
    let lastCommand = null;
    const shownCommands = state.commands.slice(-30);
    for (const c of shownCommands) {
      const cmd = h('div', 'hl-cmd');
      const head = h('div', 'hl-cmdhead');
      if (c.tool) add(head, h('span', 'hl-tool', c.tool));
      if (c.exit !== null) add(head, h('span', 'hl-meta', 'exit ' + c.exit + ', ' + c.duration + ' s'));
      add(cmd, head, h('pre', 'hl-script', '$ ' + c.command));
      add(commands.body, cmd);
      lastCommand = cmd;
      for (const o of c.outputs) {
        const out = h('div', 'hl-out ' + (o.stream === 'stderr' ? 'stderr' : ''));
        const json = jsonOrText(o.line, rawShown);
        if (json) add(out, json);
        else out.textContent = o.line;
        add(commands.body, out);
      }
      if (c.more) add(commands.body, h('div', 'hl-out', t('hunter_more', { n: c.more })));
    }
    if (state.pending) { // the command is still running: shown now, completed by its `box_cmd`
      const cmd = h('div', 'hl-cmd');
      add(cmd, add(h('div', 'hl-cmdhead'), h('span', 'hl-tool', state.pending.name)),
        h('pre', 'hl-script', '$ ' + state.pending.command));
      add(commands.body, cmd);
      lastCommand = cmd;
    }
    if (!shownCommands.length && !state.pending) add(commands.body, empty());
    // the newest command starts at the top of the block: its script is read from the first line
    commands.body.scrollTop = lastCommand ? lastCommand.offsetTop - 8 : 0;
    clear(calls.body);
    for (const c of state.calls.slice(-30)) {
      const call = h('div', 'hl-call');
      add(call, h('strong', null, c.name));
      const json = jsonOrText(c.args, rawShown);
      if (json) add(call, json);
      else add(call, h('span', null, ' ' + c.args));
      add(calls.body, call);
    }
    if (!state.calls.length) add(calls.body, empty());
    calls.body.scrollTop = calls.body.scrollHeight;
    clear(candidates.body);
    for (const c of state.candidates) {
      const badge = h('span', 'hl-badge ' + c.state, c.state === 'confirmed' ? t('hunter_confirmed')
        : c.state === 'rejected' ? t('hunter_not_confirmed') : t('hunter_pending'));
      if (c.reason) badge.title = c.reason;
      add(candidates.body, add(h('div', 'hl-card'), h('span', 'hl-id', '#' + c.number + ' ' + c.id), badge));
    }
    if (!state.candidates.length) add(candidates.body, empty());
    clear(replays.body);
    for (const r of state.replays) {
      const badge = h('span', 'hl-badge ' + (r.confirmed ? 'confirmed' : 'rejected'),
        r.confirmed ? t('hunter_confirmed') : t('hunter_not_confirmed'));
      if (r.reason) badge.title = r.reason;
      add(replays.body, add(h('div', 'hl-card'), h('span', 'hl-id', r.id), badge));
    }
    if (!state.replays.length) add(replays.body, empty());
  }

  function soon() {
    if (!timer) timer = window.setTimeout(paint, 250);
  }

  return {
    el: lane,
    // `lines` are records of any source; only the hunter's are used.
    add(lines) {
      let used = false;
      for (const rec of lines) {
        if (rec.source === 'hunter' && feed(state, rec)) used = true;
        if (rec.source === 'hunter') lane.hidden = false;
      }
      if (used) soon();
    },
    destroy() {
      window.clearTimeout(timer);
    },
  };
}
