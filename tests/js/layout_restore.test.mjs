// review P5 and P6: what is restored from localStorage is validated and clamped on both sides.
import test from 'node:test';
import assert from 'node:assert/strict';

import {
  clampWidth, DEFAULTS, fitLayout, HANDLE, loadLayout, MAXIMUMS, maxWidth, MINIMUMS, STORAGE_KEY,
} from '../../src/assay/web/static/layout.js';

function memoryStorage(initial = {}) {
  const data = { ...initial };
  return { getItem: (k) => (k in data ? data[k] : null), setItem: (k, v) => { data[k] = String(v); } };
}

const saved = (value) => memoryStorage({ [STORAGE_KEY]: JSON.stringify(value) });

test('restore clamps widths from above and ignores non finite values', () => {
  const wide = loadLayout(saved({ runs: 1e9, chat: 1e9 }), 1440);
  assert.ok(wide.runs <= MAXIMUMS.runs && wide.chat <= MAXIMUMS.chat);
  assert.ok(wide.runs + wide.chat + 2 * HANDLE + MINIMUMS.center <= 1440, JSON.stringify(wide));
  // no window width known: only the per-column maximums apply
  const unknown = loadLayout(saved({ runs: 1e9, chat: 1e9 }));
  assert.deepEqual([unknown.runs, unknown.chat], [MAXIMUMS.runs, MAXIMUMS.chat]);
  // a drawer window: the chat is not in the flow, the runs column still leaves the centre its room
  const drawer = loadLayout(saved({ runs: 1e9, chat: 1e9 }), 900);
  assert.ok(drawer.chat <= 900 && drawer.runs <= 900 - 2 * HANDLE - MINIMUMS.center);
  // a window narrower than the minimums: the minimums win
  const tiny = fitLayout(500, 500, 500);
  assert.ok(tiny.runs >= MINIMUMS.runs && tiny.chat >= MINIMUMS.chat);
  // not finite or not numbers: the defaults
  for (const junk of ['Infinity', '-Infinity', 'abc', null, {}, [], 'NaN']) {
    const got = loadLayout(saved({ runs: junk, chat: junk }), 1440);
    assert.deepEqual([got.runs, got.chat], [DEFAULTS.runs, DEFAULTS.chat], String(junk));
  }
  const odd = fitLayout(Infinity, NaN, 1440);
  assert.deepEqual([odd.runs, odd.chat], [DEFAULTS.runs, DEFAULTS.chat]);
});

test('handle ranges satisfy min <= now <= max in every window', () => {
  for (const viewport of [500, 900, 1100, 1440, 2560]) {
    for (const which of ['runs', 'chat']) {
      const max = maxWidth(which, 300, viewport);
      assert.ok(max >= MINIMUMS[which], `${which} ${viewport}`);
      const now = clampWidth(which, 1e9, 300, viewport);
      assert.ok(now >= MINIMUMS[which] && now <= max, `${which} ${viewport} ${now}`);
    }
  }
});

test('restored theme and collapsed flag are validated', () => {
  const restore = (value) => loadLayout(saved(value), 1440);
  assert.equal(restore({ theme: 'dark' }).theme, 'dark');
  assert.equal(restore({ theme: 'light' }).theme, 'light');
  for (const theme of ['<img src=x onerror=alert(1)>', 'DARK', 1, null, true, {}, '']) {
    assert.equal(restore({ theme }).theme, '', String(theme));
  }
  assert.equal(restore({ collapsed: true }).collapsed, true);
  for (const collapsed of ['true', 1, 'yes', null, {}, [], 0, false]) {
    assert.equal(restore({ collapsed }).collapsed, false, String(collapsed));
  }
  assert.equal(restore({}).theme, '');
});
