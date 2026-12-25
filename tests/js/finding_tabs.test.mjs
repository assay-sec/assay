import test from 'node:test';
import assert from 'node:assert/strict';
import { nextTab, openTab, TAB_IDS, visibleTabs } from '../../src/assay/web/static/finding-tabs.js';

test('tab ids are the five of the plan, in order', () => {
  assert.deepEqual(TAB_IDS, ['proof', 'exchanges', 'found', 'code', 'history']);
});

test('a tab with nothing recorded is hidden', () => {
  const tabs = TAB_IDS.map((id) => ({ id, filled: id !== 'exchanges' && id !== 'found' }));
  assert.deepEqual(visibleTabs(tabs), ['proof', 'code', 'history']);
  assert.deepEqual(visibleTabs([]), []);
});

test('the open tab stays while visible, else the first visible one opens', () => {
  assert.equal(openTab('code', ['proof', 'code']), 'code');
  assert.equal(openTab('exchanges', ['proof', 'code']), 'proof');
  assert.equal(openTab(null, ['history']), 'history');
  assert.equal(openTab('proof', []), null);
});

test('arrow keys wrap over the visible tabs; Home and End jump', () => {
  const v = ['proof', 'code', 'history'];
  assert.equal(nextTab('history', v, 'ArrowRight'), 'proof');
  assert.equal(nextTab('proof', v, 'ArrowLeft'), 'history');
  assert.equal(nextTab('code', v, 'Home'), 'proof');
  assert.equal(nextTab('code', v, 'End'), 'history');
  assert.equal(nextTab('code', v, 'x'), null);
  assert.equal(nextTab('code', [], 'ArrowRight'), null);
});
