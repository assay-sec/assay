// web-ux S1 (checks C1 to C7): the pure layout rules, proved in Node.
import test from 'node:test';
import assert from 'node:assert/strict';

import {
  addChip, clampWidth, DEFAULTS, dragWidth, isDrawer, keyDelta, loadLayout, nextTheme, removeChip,
  resolveTheme, saveLayout, STORAGE_KEY, TOO_MANY,
} from '../../src/assay/web/static/layout.js';

function memoryStorage(initial = {}) {
  const data = { ...initial };
  return {
    getItem: (k) => (k in data ? data[k] : null),
    setItem: (k, v) => { data[k] = String(v); },
    data,
  };
}

test('layout defaults are 280 and 380', () => {
  assert.equal(DEFAULTS.runs, 280);
  assert.equal(DEFAULTS.chat, 380);
  const layout = loadLayout(memoryStorage());
  assert.deepEqual([layout.runs, layout.chat, layout.collapsed], [280, 380, false]);
});

test('layout clamp step and restore', () => {
  // dragging the chat handle to a 150 px wide chat gives 300; the runs minimum is 200
  const chat = dragWidth('chat', 1440 - 150, 1440);
  assert.equal(chat, 150);
  assert.equal(clampWidth('chat', chat, 280, 1440), 300);
  assert.equal(clampWidth('runs', 50, 380, 1440), 200);
  // the centre keeps 360: 1440 - 380 - 12 - 360 = 688 is the room for the runs column
  assert.equal(clampWidth('runs', 900, 380, 1440), 688);
  assert.equal(clampWidth('chat', 900, 280, 1440), 788);
  // arrow keys move the handle by 16
  assert.equal(keyDelta('runs', 'ArrowRight'), 16);
  assert.equal(keyDelta('runs', 'ArrowLeft'), -16);
  assert.equal(keyDelta('chat', 'ArrowLeft'), 16);
  assert.equal(keyDelta('chat', 'ArrowRight'), -16);
  assert.equal(keyDelta('runs', 'Enter'), 0);
  // saved widths come back on the next visit
  const store = memoryStorage();
  assert.equal(saveLayout(store, { runs: 296, chat: 420, collapsed: false, theme: '' }), true);
  const back = loadLayout(store);
  assert.deepEqual([back.runs, back.chat], [296, 420]);
  // a saved width below the minimum is raised to it
  const low = memoryStorage({ [STORAGE_KEY]: JSON.stringify({ runs: 10, chat: 10 }) });
  const fixed = loadLayout(low);
  assert.deepEqual([fixed.runs, fixed.chat], [200, 300]);
});

test('layout storage throws', () => {
  const broken = {
    getItem() { throw new Error('denied'); },
    setItem() { throw new Error('denied'); },
  };
  const layout = loadLayout(broken);
  assert.deepEqual([layout.runs, layout.chat, layout.collapsed], [280, 380, false]);
  assert.equal(saveLayout(broken, layout), false);
  assert.deepEqual(loadLayout(null).runs, 280);
  const junk = memoryStorage({ [STORAGE_KEY]: '{not json' });
  assert.equal(loadLayout(junk).chat, 380);
});

test('layout collapse roundtrip', () => {
  const store = memoryStorage();
  saveLayout(store, { runs: 280, chat: 380, collapsed: true, theme: 'dark' });
  const back = loadLayout(store);
  assert.equal(back.collapsed, true);
  assert.equal(back.theme, 'dark');
  saveLayout(store, { ...back, collapsed: false });
  assert.equal(loadLayout(store).collapsed, false);
});

test('layout drawer breakpoint', () => {
  assert.equal(isDrawer(1099), true);
  assert.equal(isDrawer(1100), false);
  assert.equal(isDrawer(900), true);
  assert.equal(isDrawer(1440), false);
});

test('layout theme resolution', () => {
  assert.equal(resolveTheme('', true), 'light');
  assert.equal(resolveTheme('', false), 'light'); // enterprise-ui: light is the default (AD-500)
  assert.equal(resolveTheme('light', true), 'light');
  assert.equal(resolveTheme('dark', false), 'dark');
  assert.equal(nextTheme('', true), 'dark');
  assert.equal(nextTheme('light', false), 'dark');
  assert.equal(nextTheme('dark', true), 'light');
});

test('chips max five and remove', () => {
  let chips = [];
  for (let i = 1; i <= 5; i += 1) {
    const r = addChip(chips, { kind: 'finding', id: 'f' + i });
    assert.equal(r.error, null);
    chips = r.chips;
  }
  assert.equal(chips.length, 5);
  const sixth = addChip(chips, { kind: 'finding', id: 'f6' });
  assert.equal(sixth.error, 'no máximo 5 itens de contexto');
  assert.equal(sixth.error, TOO_MANY);
  assert.equal(sixth.chips.length, 5);
  // the same item twice stays one chip
  assert.equal(addChip(chips, { kind: 'finding', id: 'f1' }).chips.length, 5);
  chips = removeChip(chips, { kind: 'finding', id: 'f3' });
  assert.deepEqual(chips.map((c) => c.id), ['f1', 'f2', 'f4', 'f5']);
  assert.equal(addChip(chips, { kind: 'group', id: 'g' }).error, null);
});
