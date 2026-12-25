// The Investigate page (enterprise-ui S4, criterion 18): the conversation on the left (the same
// assistant panel as the drawer, moved here while this page is open), the findings it cites on the
// right, scope chips (run, finding) above the input and the driver and limits line below. The chat
// route and its limits are unchanged; the cited findings are read from the conversation the chat
// column holds (it survives navigation) and from its context chips. Every text goes in with textContent.
import { add, clear, h, card } from './dom.js';
import { t } from './i18n.js';
import { citedFindings } from './console-model.js';

// The texts of the agent's answers in the chat column, and the ids of its context chips: the same
// state the chat column renders, so a conversation that survives navigation is cited again.
export function chatTexts(col) {
  return Array.from(col.querySelectorAll('.chat-line.agent .chat-text')).map((e) => e.textContent || '');
}

export function chipIdsOf(col) {
  return Array.from(col.querySelectorAll('.ctx-chip[data-id]')).map((e) => e.getAttribute('data-id'));
}

// ctx: { el, run, rows (table rows), api, go, onLeave, chatCol, parkChat }
export function renderInvestigate(ctx) {
  const wrap = h('div', 'inv');
  const left = h('div', 'inv-chat');
  const right = card(null, 'inv-side');
  add(right, h('h2', 'fp-heading', t('inv_cited')));
  const list = h('div', 'inv-cited');
  add(right, list);
  add(wrap, left, right);
  add(ctx.el, h('h1', 'view-title', t('nav_investigate')), h('p', 'muted inv-lead', t('inv_lead')), wrap);

  const scope = h('div', 'inv-scope');
  add(scope, h('span', 'muted', t('inv_scope')), h('span', 'ctx-chip inv-run', t('inv_scope_run', { run: ctx.run ? ctx.run.id : '-' })));
  const driver = h('p', 'muted inv-driver');
  ctx.chatCol.classList.add('col-chat-inline');
  add(left, scope, ctx.chatCol, driver);
  ctx.api('GET', '/api/assistant').then((info) => {
    driver.textContent = info && info.driver
      ? t('inv_driver', { driver: info.driver, minutes: info.max_minutes, steps: info.max_steps })
      : t('inv_no_driver');
  }).catch(() => {});

  function paint() {
    clear(list);
    const found = citedFindings(chatTexts(ctx.chatCol), chipIdsOf(ctx.chatCol), ctx.rows);
    if (!found.length) {
      add(list, h('p', 'muted', t('inv_cited_none')));
      return;
    }
    for (const r of found) {
      const b = h('button', 'inv-finding');
      b.type = 'button';
      add(b, h('span', 'sev-pill sev-' + r.severity, t('severity_' + r.severity)), h('span', 'inv-title', r.title),
        h('span', 'inv-where mono', r.where || ''));
      b.addEventListener('click', () => ctx.go('finding', { id: r.id }));
      add(list, b);
    }
  }
  // An answer arrives, or the chips row or the log of the chat changes (a chip added or removed,
  // a conversation opened): paint again. The observers watch only those two containers.
  const onAnswer = () => paint();
  document.addEventListener('assay:answer', onAnswer);
  const watched = new MutationObserver(paint);
  const watchChat = () => {
    watched.disconnect();
    for (const sel of ['.chips-row', '.chat-log']) {
      const node = ctx.chatCol.querySelector(sel);
      if (node) watched.observe(node, { childList: true });
    }
  };
  const rebuilt = new MutationObserver(() => {
    watchChat(); // the chat panel was drawn again
    paint();
  });
  rebuilt.observe(ctx.chatCol, { childList: true });
  watchChat();
  paint();
  ctx.onLeave(() => {
    document.removeEventListener('assay:answer', onAnswer);
    watched.disconnect();
    rebuilt.disconnect();
    ctx.chatCol.classList.remove('col-chat-inline');
    ctx.parkChat();
  });
}
