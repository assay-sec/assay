// The assistant column (web-mode S3-S5, web-ux S1-S2). It registers with the dashboard through
// `registerPanel`. Every piece of text it shows (the agent's answers, tool arguments, command
// output, memories, code) is put in the page with textContent, never as HTML (criterion 26). The
// controls (send, continue, confirm, deny, close) are drawn from the server's `meta` of the
// conversation, so a reopened conversation shows exactly what is still waiting for the user.
import {
  api, closeChatDrawer, collapseAssistant, onContext, onContextDrop, registerPanel, reloadReport,
  trackTask,
} from '/static/dashboard.js';
import { createEmptyState } from '/static/chat-empty.js';
import { addChip, keepOnNavigate, removeChip, TOO_MANY } from '/static/layout.js';
import {
  conversationLabel, copyText, diffLines, formatMeter, StreamBuffer,
} from '/static/format.js';
import { t } from '/static/i18n.js';
import { codeFailure, codeLookup } from '/static/code-lookup-model.js';
import { canHaveExcerpt } from '/static/evidence-model.js';
import { renderMarkdown } from '/static/markdown.js';

const EVENTS = [
  'opened', 'user', 'text', 'text_delta', 'tool_call', 'tool_result', 'cost', 'status', 'note', 'error',
  'blocked', 'continued', 'system', 'candidate', 'command', 'preference_proposed',
  'preference_saved', 'preference_denied', 'preference_not_saved', 'session_request',
  'session_unavailable', 'session_confirmed', 'session_denied', 'session_opened',
  'session_failed', 'session_closing', 'session_closed', 'action_suggested', 'action_run',
  'action_dismissed', 'action_expired', 'patch_proposed',
];
const CONTROL_EVENTS = new Set([
  'status', 'blocked', 'continued', 'session_request', 'session_unavailable', 'session_confirmed',
  'session_denied', 'session_opened', 'session_failed', 'session_closed',
  'preference_proposed', 'preference_saved', 'preference_denied', 'preference_not_saved',
  'action_run', 'user',
]);

let activePanel = null; // the panel of the open run; the 💬 buttons talk to it

function h(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined && text !== null) e.textContent = String(text);
  if (tag === 'input' || tag === 'select' || tag === 'textarea') {
    e.id = 'chat-field-' + Math.random().toString(36).slice(2, 8);
    e.name = e.id;
  }
  return e;
}

function add(parent, ...children) {
  for (const c of children) if (c) parent.appendChild(c);
  return parent;
}

function clear(e) {
  while (e.firstChild) e.removeChild(e.firstChild);
}

function button(label, onClick) {
  const b = h('button', null, label);
  b.type = 'button';
  b.addEventListener('click', onClick);
  return b;
}

function pretty(value) {
  try {
    return JSON.stringify(value);
  } catch (e) {
    return String(value);
  }
}

function describe(name, d) {
  switch (name) {
    case 'user': return ['you', d.text];
    case 'text': return ['agent', d.text];
    case 'tool_call': return ['tool', d.name, pretty(d.arguments)];
    case 'tool_result': return ['result', d.name, pretty(d.result)];
    case 'command': return ['box', '$ ' + d.command + '\n' + (d.stdout || '') + (d.stderr || '')
      + t('box_exit', { code: d.exit_code })];
    case 'candidate': return ['candidate', d.severity + ' ' + d.title + ' (' + d.id + ')'];
    case 'error': return ['error', d.message];
    case 'blocked': return ['stopped', d.reason];
    case 'continued': return ['info', t('continued')];
    case 'note': case 'system': return ['info', d.text];
    case 'session_request': return ['session', t('session_asks')];
    case 'session_unavailable': return ['session', t('session_unavailable', { reason: d.reason })];
    case 'session_confirmed': return ['session', t('session_confirmed')];
    case 'session_denied': return ['session', t('session_denied')];
    case 'session_opened': return ['session', t('session_open')];
    case 'session_failed': return ['session', t('session_failed', { reason: d.reason })];
    case 'session_closing': return ['session', t('session_closing', { reason: d.reason })];
    case 'session_closed': return ['session', t('session_closed', {
      reason: d.reason, reproduced: d.reproduced.length, discarded: d.discarded.length,
    })
      + d.reproduced.map((c) => '\n  ' + t('session_reproduced', c)).join('')
      + d.discarded.map((c) => '\n  ' + t('session_discarded', c)).join('')];
    case 'preference_proposed': return ['memory', t('pref_proposed', { text: d.text })];
    case 'preference_saved': return ['memory', t('pref_saved', { n: d.n })];
    case 'preference_denied': return ['memory', t('pref_denied', { n: d.n })];
    case 'preference_not_saved': return ['memory', t('pref_not_saved', { reason: d.reason })];
    default: return null;
  }
}

// The excerpt under a chip: numbered lines, the finding's line marked (criterion 33).
function drawExcerpt(box, data) {
  clear(box);
  const code = h('div', 'excerpt');
  data.lines.forEach((text, i) => {
    const n = data.start_line + i;
    const row = h('div', n === data.line ? 'hl' : '');
    add(row, h('span', 'no', n), h('span', null, text));
    add(code, row);
  });
  add(box, h('div', 'muted', data.path), code);
}

async function loadExcerpt(run, chip, box) {
  if (chip.code === false) { // the finding page said there is no file and line
    add(box, h('div', 'muted', t('no_excerpt')));
    return;
  }
  try {
    const data = await api(
      'GET',
      '/api/runs/' + encodeURIComponent(run) + '/findings/' + encodeURIComponent(chip.id) + '/code?soft=1',
    );
    const lookup = codeLookup(data);
    if (lookup.show === 'message') {
      add(box, h('div', 'muted', t(lookup.key)));
      return;
    }
    drawExcerpt(box, data);
  } catch (e) {
    const why = codeFailure(e, 'no_excerpt');
    clear(box);
    add(box, h('div', 'muted', t(why.key, { reason: why.reason })));
  }
}

function openPanel(ui, state) {
  const col = ui.chatCol;
  clear(col);
  const run = state.current;
  if (ui.chatLeave) ui.chatLeave(run);
  if (ui.chatClose) ui.chatClose();

  const head = h('div', 'chat-head');
  add(head, h('h2', null, t('assistant')));
  const headButtons = h('div', 'form-row');
  add(headButtons, button(t('collapse'), () => collapseAssistant()), button(t('close'), () => closeChatDrawer()));
  headButtons.firstChild.classList.add('collapse-btn');
  headButtons.lastChild.classList.add('drawer-close');
  add(head, headButtons);
  const bar = h('div', 'chat-list');
  const log = h('div', 'chat-log');
  const controls = h('div', 'chat-controls');
  const form = h('div', 'chat-form');
  const chipsRow = h('div', 'chips-row');
  const chipNote = h('div', 'error');
  const row = h('div', 'form-row');
  const input = h('textarea');
  input.rows = 2;
  input.placeholder = t('placeholder');
  const send = button(t('send'), () => submit());
  add(row, input, send);
  add(form, chipsRow, chipNote, row);
  const meter = h('div', 'chat-meter muted');
  add(col, head, meter, bar, log, controls, form);

  // before the first message the log holds the intro and the prompts for this view (V10)
  const empty = createEmptyState({
    view: () => state.view,
    fill: (text) => {
      input.value = text; // fills the composer; sending is the user's decision
      input.focus();
    },
    loadDriver: () => api('GET', '/api/assistant'),
  });
  add(log, empty.el);
  const onRoute = () => {
    empty.redraw();
    const kept = keepOnNavigate(chips, window.location.hash);
    if (kept.length !== chips.length) {
      chips = kept;
      drawChips();
    }
  };
  window.addEventListener('hashchange', onRoute);

  let chatId = null;
  let source = null;
  let meta = null;
  let chips = [];
  let listedTitle = '';
  ui.chatClose = () => {
    if (source) source.close();
    source = null;
    window.removeEventListener('hashchange', onRoute);
    if (activePanel === panel) activePanel = null;
  };
  // criterion 30: another run opens, so the buttons still waiting here are stale
  ui.chatLeave = (nextRun) => {
    if (chatId && nextRun !== run) {
      api('POST', '/api/chats/' + encodeURIComponent(chatId) + '/actions/expire').catch(() => {});
    }
  };

  function drawChips() {
    clear(chipsRow);
    for (const entry of chips) {
      const pill = h('span', 'ctx-chip');
      pill.dataset.id = entry.chip.id;
      const x = h('button', null, 'x');
      x.type = 'button';
      x.title = t('chip_remove');
      x.ariaLabel = t('chip_remove');
      x.addEventListener('click', () => {
        chips = removeChip(chips, entry.chip);
        chipNote.textContent = '';
        drawChips();
      });
      add(pill, h('span', 'title', (entry.chip.kind === 'group' ? t('chip_group') : '') + entry.chip.title),
        x);
      const wrap = h('div', 'chip-block');
      add(wrap, pill, entry.box);
      add(chipsRow, wrap);
    }
  }

  // `quiet` is the finding page: the chip is attached without opening or focusing anything, and it
  // leaves with the page unless the user kept it with the 💬 button.
  function attach(chip, opts) {
    const quiet = Boolean(opts && opts.quiet);
    const result = addChip(chips.map((e) => e.chip), { kind: chip.kind, id: chip.id });
    if (result.error) {
      if (!quiet) chipNote.textContent = result.error === TOO_MANY ? t('too_many') : result.error;
      return;
    }
    chipNote.textContent = '';
    const same = chips.find((e) => e.chip.kind === chip.kind && e.chip.id === chip.id);
    if (same) {
      if (!quiet) {
        same.fromPage = false;
        input.focus();
      }
      return;
    }
    const box = h('div', 'excerpt-box');
    chips.push({ chip, box, fromPage: quiet, hash: window.location.hash });
    drawChips();
    if (chip.kind === 'finding' && canHaveExcerpt(chip.fkind)) loadExcerpt(run, chip, box);
    if (!quiet) input.focus();
  }

  function detach(chip) {
    const before = chips.length;
    chips = chips.filter((e) => !(e.fromPage && e.chip.kind === chip.kind && e.chip.id === chip.id));
    if (chips.length !== before) drawChips();
  }

  async function refresh() {
    if (!chatId) return;
    try {
      meta = await api('GET', '/api/chats/' + encodeURIComponent(chatId));
    } catch (e) {
      return;
    }
    drawMeter();
    send.disabled = meta.state !== 'idle' || meta.trusted === false;
    drawControls();
    syncActions();
    if (meta.title !== listedTitle) loadList(); // the first message names the conversation
  }

  function drawMeter() {
    clear(meter);
    if (!meta) return;
    const m = formatMeter(meta.usage);
    const when = meta.driver + (meta.model ? ' ' + meta.model : '') + ' - ' + t('state_' + meta.state);
    add(meter, h('span', null, m.cost), h('span', null, m.steps), h('span', null, m.minutes),
      h('span', null, when));
  }

  async function act(method, path) {
    try {
      await api(method, path);
    } catch (e) {
      add(log, h('div', 'chat-line error', e.message));
    }
    refresh();
  }

  function drawControls() {
    clear(controls);
    const base = '/api/chats/' + encodeURIComponent(chatId);
    if (meta.trusted === false) add(controls, h('p', 'error', t('untrusted_chat')));
    if (meta.blocked) {
      add(controls, h('p', 'error', t('stopped_prefix') + meta.blocked));
      add(controls, button(t('continue_new_cap'), () => act('POST', base + '/continue')));
    }
    if (meta.pending_session) {
      const c = meta.pending_session;
      const card = h('div', 'panel');
      add(card, h('p', null, t('session_ask_card')));
      add(card, h('p', 'muted', t('session_ceilings', {
        budget: c.max_usd === null ? t('no_budget') : '$' + c.max_usd,
        minutes: c.max_minutes,
        steps: c.max_steps,
        driver: c.driver,
        model: c.model,
      })));
      add(card, button(t('confirm'), () => act('POST', base + '/session/confirm')),
        button(t('deny'), () => act('POST', base + '/session/deny')));
      add(controls, card);
    }
    if (meta.session) {
      add(controls, button(t('close_session'), () => act('DELETE', base + '/session')));
    }
    for (const p of meta.preferences) {
      if (p.status !== 'pending') continue;
      const card = h('div', 'panel');
      add(card, h('p', null, t('pref_ask', { text: p.text })));
      add(card, button(t('save'), () => act('POST', base + '/preferences/' + p.n + '/confirm')),
        button(t('discard'), () => act('POST', base + '/preferences/' + p.n + '/deny')));
      add(controls, card);
    }
  }

  const streams = new StreamBuffer();
  const agentRows = new Map(); // message id -> the row that shows it

  // The agent's text is Markdown, rendered by markdown.js (nodes only); a message streams into
  // one row and its final `text` replaces the deltas (criteria 13 and 16).
  function showAgent(id, text) {
    let row = agentRows.get(id);
    if (!row) {
      row = h('div', 'chat-line agent');
      add(row, h('strong', 'who', t('who_agent') + ': '), h('div', 'chat-text'));
      agentRows.set(id, row);
      add(log, row);
    }
    const body = row.lastChild;
    clear(body);
    add(body, renderMarkdown(text));
    log.scrollTop = log.scrollHeight;
  }

  // Suggested actions (S3). The card says what the button does from fixed texts and the run's own
  // finding title; the model's label is only the text of the button, shown after them (F4).
  const actionCards = new Map();

  function badgeText(a) {
    return a.kind === 'mark_note' ? t('badge_mark_note_' + a.status) : t('badge_' + a.kind);
  }

  function setActionState(n, state) {
    const c = actionCards.get(n);
    if (!c) return;
    if (c.card.dataset.state === 'invalid') return; // nothing brings an invalid action back
    const live = state === 'pending';
    c.card.dataset.state = state;
    c.run.disabled = !live;
    c.skip.disabled = !live;
    c.note.textContent = live ? '' : t('action_state_' + state);
  }

  async function runAction(n) {
    const c = actionCards.get(n);
    if (!c) return;
    c.run.disabled = true;
    c.skip.disabled = true;
    c.note.textContent = t('action_state_running');
    const base = '/api/chats/' + encodeURIComponent(chatId) + '/actions/' + n;
    try {
      const res = await api('POST', base + '/run');
      setActionState(n, 'done');
      if (res.task_id) trackTask(res.task_id);
      if (res.kind === 'mark_note') reloadReport();
    } catch (e) {
      setActionState(n, 'pending');
      add(log, h('div', 'chat-line error', e.message));
    }
    refresh();
  }

  async function dismissAction(n) {
    try {
      await api('POST', '/api/chats/' + encodeURIComponent(chatId) + '/actions/' + n + '/dismiss');
      setActionState(n, 'dismissed');
    } catch (e) {
      add(log, h('div', 'chat-line error', e.message));
    }
  }

  function markInvalid(n) {
    const c = actionCards.get(n);
    if (!c) return;
    c.card.dataset.state = 'invalid';
    c.run.disabled = true;
    c.skip.disabled = true;
    c.note.textContent = t('action_state_invalid');
  }

  // What the server holds now wins over what the event said: the title is the run's own, found by
  // the finding id, and an action whose finding is not in the run is invalid and cannot run.
  function syncActions() {
    for (const a of meta.actions || []) {
      const c = actionCards.get(a.n);
      if (!c) continue;
      if (a.state === 'invalid') markInvalid(a.n);
      else if (a.title) c.title.textContent = a.title;
    }
  }

  function addAction(a) {
    if (actionCards.has(a.n)) return;
    const card = h('div', 'action-card');
    const head = h('div', 'action-head');
    const title = h('strong', 'action-title', a.title);
    add(head, h('span', 'chat-badge chat-badge-' + a.kind, a.kind ? badgeText(a) : t('badge_unknown')), title);
    const body = h('div', 'form-row');
    const runBtn = button(a.label, () => runAction(a.n));
    runBtn.classList.add('action-run');
    const skip = button(t('action_dismiss'), () => dismissAction(a.n));
    const note = h('span', 'muted');
    add(body, runBtn, skip, note);
    add(card, head, body);
    actionCards.set(a.n, { card, run: runBtn, skip, note, title });
    if (a.invalid) markInvalid(a.n);
    add(log, card);
    log.scrollTop = log.scrollHeight;
  }

  // A proposed patch (S4): text only, never applied; the copy button puts it on the clipboard.
  const patchCards = new Set();

  function addPatch(d) {
    if (patchCards.has(d.n)) return;
    patchCards.add(d.n);
    const card = h('div', 'patch-card');
    const head = h('div', 'action-head');
    add(head, h('span', 'chat-badge', t('patch_title')), h('strong', 'patch-path', d.path));
    const pre = h('pre', 'patch');
    for (const l of diffLines(d.diff)) add(pre, h('div', 'dl ' + l.cls, l.text));
    const copy = button(t('copy'), async () => {
      const ok = await copyText(d.diff, window.navigator.clipboard);
      if (ok) {
        note.textContent = t('copied');
      } else {
        window.getSelection().selectAllChildren(pre);
        note.textContent = t('copy_manual');
      }
    });
    const note = h('span', 'muted');
    add(card, head, pre, add(h('div', 'form-row'), copy, note));
    add(log, card);
    log.scrollTop = log.scrollHeight;
  }

  // The tool trace: the tool's name is shown, the raw JSON stays behind a details toggle and is
  // put in with textContent like every other text.
  function addTrace(cls, name, raw_json) {
    const rowEl = h('div', 'chat-line ' + cls);
    const raw = h('pre', 'trace-raw', raw_json);
    raw.hidden = true;
    const toggle = button(t('details'), () => {
      raw.hidden = !raw.hidden;
      toggle.ariaExpanded = String(!raw.hidden);
    });
    toggle.classList.add('trace-toggle');
    toggle.ariaExpanded = 'false';
    add(rowEl, h('strong', 'who', t('who_' + cls) + ': '), h('span', 'chat-text', name), toggle, raw);
    add(log, rowEl);
    log.scrollTop = log.scrollHeight;
  }

  function line(name, data) {
    if (name === 'patch_proposed') {
      addPatch(data);
      return;
    }
    if (name === 'action_suggested') {
      addAction(data);
      return;
    }
    if (name === 'action_run') {
      setActionState(data.n, 'done');
      return;
    }
    if (name === 'action_dismissed') {
      setActionState(data.n, 'dismissed');
      return;
    }
    if (name === 'action_expired') {
      setActionState(data.n, 'expired');
      return;
    }
    if (name === 'text_delta') {
      showAgent(data.message_id, streams.delta(data.message_id, data.delta));
      return;
    }
    if (name === 'text') {
      const id = data.message_id || 'legacy-' + log.childNodes.length;
      showAgent(id, streams.final(id, data.text));
      document.dispatchEvent(new CustomEvent('assay:answer', { detail: { text: data.text } }));
      return;
    }
    const d = describe(name, data);
    if (!d) return;
    if (d.length === 3) {
      addTrace(d[0], d[1], d[2]); // the tool trace: the raw JSON is behind a details toggle
      return;
    }
    const rowEl = h('div', 'chat-line ' + d[0]);
    add(rowEl, h('strong', 'who', t('who_' + d[0]) + ': '), h('span', 'chat-text', d[1]));
    add(log, rowEl);
    log.scrollTop = log.scrollHeight;
  }

  function follow(id) {
    chatId = id;
    clear(log);
    agentRows.clear();
    actionCards.clear();
    patchCards.clear();
    if (source) source.close();
    source = new EventSource('/api/chats/' + encodeURIComponent(id) + '/events');
    for (const name of EVENTS) {
      source.addEventListener(name, (ev) => {
        let data = {};
        try {
          data = JSON.parse(ev.data);
        } catch (e) {
          data = {};
        }
        line(name, data);
        if (CONTROL_EVENTS.has(name) || name === 'cost') refresh();
      });
    }
    refresh();
  }

  async function ensureChat() {
    if (chatId) return true;
    try {
      const created = await api('POST', '/api/chats', { run });
      follow(created.id);
      loadList();
      return true;
    } catch (e) {
      add(log, h('div', 'chat-line error', e.message));
      return false;
    }
  }

  async function submit() {
    const text = input.value.trim();
    if (!text) return;
    if (!(await ensureChat())) return;
    const body = { text };
    if (chips.length) body.context = chips.map((e) => ({ kind: e.chip.kind, id: e.chip.id }));
    input.value = '';
    try {
      await api('POST', '/api/chats/' + encodeURIComponent(chatId) + '/messages', body);
      chips = [];
      drawChips();
    } catch (e) {
      add(log, h('div', 'chat-line error', e.message));
      input.value = text;
    }
    refresh();
  }

  input.addEventListener('keydown', (ev) => {
    if (ev.key === 'Enter' && !ev.shiftKey) {
      ev.preventDefault();
      submit();
    }
  });

  async function newChat() {
    chatId = null;
    clear(log);
    add(log, empty.el);
    agentRows.clear();
    actionCards.clear();
    patchCards.clear();
    clear(controls);
    if (source) source.close();
    source = null;
    meta = null;
    clear(meter);
    input.focus();
  }

  async function loadList() {
    clear(bar);
    add(bar, button(t('new_chat'), newChat));
    listedTitle = meta ? meta.title : '';
    try {
      const data = await api('GET', '/api/runs/' + encodeURIComponent(run) + '/chats');
      for (const c of data.chats) {
        const label = conversationLabel(c);
        const b = button(label.title, () => follow(c.id));
        b.title = label.title + ' - ' + label.detail;
        if (c.id === chatId) b.classList.add('current');
        add(bar, b, h('div', 'muted', label.detail + (c.trusted === false ? ' - ' + t('untrusted_tag') : '')));
      }
    } catch (e) {
      add(bar, h('span', 'error', e.message));
    }
  }

  const ask = (text) => {
    input.value = text;
    return submit();
  };
  const panel = { attach, detach, ask };
  activePanel = panel;
  ui.ask = (text) => { // the drawer, the console and the palette send a question through this panel
    panel.ask(String(text));
    return true;
  };
  send.disabled = false;
  loadList();
  for (const w of waiting.splice(0)) panel.attach(w.chip, w.opts);
}

const waiting = []; // chips that arrived before the panel of the first run opened
onContext((chip, opts) => {
  if (activePanel) activePanel.attach(chip, opts);
  else waiting.push({ chip, opts });
});
onContextDrop((chip) => {
  if (activePanel) activePanel.detach(chip);
  else {
    const at = waiting.findIndex((w) => w.chip.id === chip.id && w.opts && w.opts.quiet);
    if (at >= 0) waiting.splice(at, 1);
  }
});
registerPanel(openPanel);
