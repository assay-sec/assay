import test from 'node:test';
import assert from 'node:assert/strict';
import { FakeElement, installDom } from './fake-dom.mjs';

const A = 'aaaaaaaaaaaaaaaa';
const rows = [{ id: A, title: 'Cited one', severity: 'high', where: 'a.py:1' }];

class FakeObserver {
  static live = new Set();
  constructor(fn) { this.fn = fn; this.targets = []; }
  observe(node) { this.targets.push(node); FakeObserver.live.add(this); }
  disconnect() { this.targets = []; FakeObserver.live.delete(this); }
  fire() { this.fn([]); }
}

function chatColumn(answer) {
  const col = new FakeElement('aside');
  col.setAttribute('class', 'col-chat');
  const log = new FakeElement('div');
  log.setAttribute('class', 'chat-log');
  const chips = new FakeElement('div');
  chips.setAttribute('class', 'chips-row');
  col.appendChild(log);
  col.appendChild(chips);
  if (answer) {
    const line = new FakeElement('div');
    line.setAttribute('class', 'chat-line agent');
    const text = new FakeElement('div');
    text.setAttribute('class', 'chat-text');
    text.textContent = answer;
    line.appendChild(text);
    log.appendChild(line);
  }
  return { col, log, chips };
}

async function mount(col) {
  const { renderInvestigate } = await import('../../src/assay/web/static/investigate-view.js');
  const root = installDom();
  globalThis.MutationObserver = FakeObserver;
  const listeners = [];
  document.addEventListener = (type, fn) => listeners.push([type, fn]);
  document.removeEventListener = (type, fn) => {
    const at = listeners.findIndex((l) => l[1] === fn);
    if (at >= 0) listeners.splice(at, 1);
  };
  const leaves = [];
  renderInvestigate({
    el: root, run: { id: 'r1' }, rows, api: () => Promise.resolve({}), go() {}, chatCol: col,
    onLeave: (fn) => leaves.push(fn), parkChat() {},
  });
  return { root, listeners, leave: () => leaves.forEach((fn) => fn()) };
}

test('investigate: re-entering shows the citations of the conversation the chat column kept', async () => {
  const { col } = chatColumn('The risk is in ' + A + ' as said.');
  const first = await mount(col);
  assert.equal(first.root.byClass('inv-finding').length, 1);
  first.leave();
  const second = await mount(col); // navigation away and back: a new view, the same chat column
  assert.equal(second.root.byClass('inv-finding').length, 1);
  assert.match(second.root.byClass('inv-title')[0].textContent, /Cited one/);
});

test('investigate: no polling, observers are scoped to the chat containers and go on leave', async () => {
  FakeObserver.live.clear();
  const intervals = [];
  const { col, log, chips } = chatColumn('');
  const view = await mount(col);
  globalThis.window.setInterval = (...a) => intervals.push(a);
  assert.equal(intervals.length, 0);
  assert.equal(view.root.byClass('inv-finding').length, 0);
  const watched = [...FakeObserver.live].flatMap((o) => o.targets);
  assert.ok(watched.includes(chips) && watched.includes(log) && watched.includes(col));
  // a chip is added in the composer: the observer fires and the column paints it
  const pill = new FakeElement('span');
  pill.setAttribute('class', 'ctx-chip');
  pill.setAttribute('data-id', A);
  chips.appendChild(pill);
  [...FakeObserver.live].forEach((o) => o.fire());
  assert.equal(view.root.byClass('inv-finding').length, 1);
  view.leave();
  assert.equal(FakeObserver.live.size, 0);
  assert.equal(view.listeners.length, 0);
});
