import test from 'node:test';
import assert from 'node:assert/strict';
import {
  CONSOLE_MAX_LINES, citedFindings, citedIds, isConsoleKey, keepLines, parseConsole, serializeConsole, sourceChips,
} from '../../src/assay/web/static/console-model.js';
import { buildGroups } from '../../src/assay/web/static/palette-model.js';

const rows = [{ id: 'aaaaaaaaaaaaaaaa', title: 'One' }, { id: 'bbbbbbbbbbbbbbbb', title: 'Two' }];

test('the console starts collapsed on the assistant tab and keeps what was saved', () => {
  assert.deepEqual(parseConsole(null), { open: false, tab: 'assistant' });
  assert.deepEqual(parseConsole('{bad'), { open: false, tab: 'assistant' });
  assert.deepEqual(parseConsole(serializeConsole({ open: true, tab: 'logs' })), { open: true, tab: 'logs' });
  assert.deepEqual(parseConsole('{"open":true,"tab":"x"}'), { open: true, tab: 'assistant' });
});

test('Ctrl+backtick toggles, other chords do not', () => {
  assert.equal(isConsoleKey({ ctrlKey: true, key: '`' }), true);
  assert.equal(isConsoleKey({ ctrlKey: true, metaKey: true, key: '`' }), false);
  assert.equal(isConsoleKey({ ctrlKey: false, key: '`' }), false);
});

test('source chips name only the findings of the run, once, in order', () => {
  const text = 'See bbbbbbbbbbbbbbbb and aaaaaaaaaaaaaaaa, again bbbbbbbbbbbbbbbb, and cccccccccccccccc.';
  assert.deepEqual(citedIds(text, ['aaaaaaaaaaaaaaaa', 'bbbbbbbbbbbbbbbb']), ['bbbbbbbbbbbbbbbb', 'aaaaaaaaaaaaaaaa']);
  assert.deepEqual(sourceChips(text, rows).map((c) => c.title), ['Two', 'One']);
  assert.deepEqual(sourceChips('nothing', rows), []);
});

test('cited findings: context chips first, then the answers, capped', () => {
  const out = citedFindings(['x bbbbbbbbbbbbbbbb'], ['aaaaaaaaaaaaaaaa', 'zzzz'], rows);
  assert.deepEqual(out.map((r) => r.id), ['aaaaaaaaaaaaaaaa', 'bbbbbbbbbbbbbbbb']);
  assert.equal(citedFindings(['aaaaaaaaaaaaaaaa bbbbbbbbbbbbbbbb'], [], rows, 1).length, 1);
});

test('the palette gets an Ask group first, a typed query is itself a question, Go to splits the actions', () => {
  const titles = { actions: 'Actions', runs: 'Runs', findings: 'F', ask: 'Ask Assay', goto: 'Go to' };
  const actions = [{ id: 'go:findings', label: 'Go to Findings' }, { id: 'theme', label: 'Toggle theme' }];
  const asks = [{ id: 'ask:1', label: 'Explain the critical ones', text: 'Explain the critical ones' }];
  const empty = buildGroups({ query: '', actions, runs: [], asks }, titles);
  assert.deepEqual(empty.map((g) => g.title), ['Ask Assay', 'Go to', 'Actions']);
  const typed = buildGroups({ query: 'what is new', actions, runs: [], asks }, titles);
  assert.equal(typed[0].items[0].text, 'what is new');
  assert.equal(typed[0].items[0].id, 'ask:free');
  // without the new titles the groups are what they were
  assert.deepEqual(buildGroups({ query: '', actions, runs: [] }, { actions: 'A', runs: 'R', findings: 'F' }).map((g) => g.id), ['actions']);
});

test('the console keeps only the last lines', () => {
  let kept = [];
  for (let i = 0; i < CONSOLE_MAX_LINES + 25; i += 1) kept = keepLines(kept, { kind: 'answer', text: 'line ' + i });
  assert.equal(CONSOLE_MAX_LINES, 500);
  assert.equal(kept.length, CONSOLE_MAX_LINES);
  assert.equal(kept[0].text, 'line 25');
  assert.equal(kept[kept.length - 1].text, 'line ' + (CONSOLE_MAX_LINES + 24));
  assert.deepEqual(keepLines(undefined, { text: 'a' }, 2), [{ text: 'a' }]);
});
