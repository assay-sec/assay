// hunt-view: the pure rules of the Hunt view, proved in Node with the values of the plan.
import test from 'node:test';
import assert from 'node:assert/strict';

import {
  collapse, costLabel, countRows, defaultRun, defaultTask, durationLabel, filterTasks, mergePage,
  runStatus, shouldRefresh, taskStatus, timelineKey, timelinePath, usage,
} from '../../src/assay/web/static/hunt-model.js';
import { buildHash, parseHash } from '../../src/assay/web/static/router.js';

test('run status falls back to interrupted, task status to ended', () => {
  assert.equal(runStatus('running'), 'running');
  assert.equal(runStatus('<b>x</b>'), 'interrupted');
  assert.equal(taskStatus('not_reached'), 'not_reached');
  assert.equal(taskStatus('zzz'), 'ended');
});

test('usage and cost', () => {
  assert.equal(usage(26, 200, 'unknown'), '26 / 200');
  assert.equal(usage(26, null, 'unknown'), '26');
  assert.equal(usage(null, 200, 'unknown'), 'unknown');
  assert.equal(costLabel(null, 'unknown'), 'unknown');
  assert.equal(costLabel(0.0123, 'unknown'), '$0.0123');
  assert.equal(costLabel(2.5, 'unknown'), '$2.50');
});

test('default run is the newest with a hunt; a wanted one wins when listed', () => {
  const runs = [{ id: 'b' }, { id: 'a' }];
  assert.equal(defaultRun(runs, null), 'b');
  assert.equal(defaultRun(runs, 'a'), 'a');
  assert.equal(defaultRun(runs, 'zzz'), 'b');
  assert.equal(defaultRun([], 'a'), null);
});

test('counts, default task and filter', () => {
  const tasks = [
    { id: 'T-1', status: 'ended' }, { id: 'T-2', status: 'interrupted' }, { id: 'T-3', status: 'not_reached' },
  ];
  assert.deepEqual(countRows({ ended: 1, not_reached: 188 }).map((c) => c.n), [0, 0, 1, 0, 188]);
  assert.equal(defaultTask(tasks, null), 'T-2');
  assert.equal(defaultTask(tasks, 'T-3'), 'T-3');
  assert.equal(defaultTask([], null), null);
  assert.equal(filterTasks(tasks, 'ended').length, 1);
  assert.equal(filterTasks(tasks, '').length, 3);
});

test('an output collapses after 20 lines', () => {
  const text = Array.from({ length: 25 }, (_, i) => 'l' + i).join('\n');
  const c = collapse(text);
  assert.equal(c.hidden, 5);
  assert.equal(c.head.split('\n').length, 20);
  assert.equal(collapse('a\nb').hidden, 0);
  assert.equal(collapse(Array.from({ length: 20 }, () => 'x').join('\n')).hidden, 0);
});

test('timeline paging', () => {
  assert.equal(timelinePath('r 1', 'T-a', 200), '/api/runs/r%201/hunt/tasks/T-a/timeline?from=200&limit=200');
  const first = mergePage([], { from: 0, events: [1, 2] });
  assert.deepEqual(mergePage(first, { from: 2, events: [3] }), [1, 2, 3]);
  assert.deepEqual(mergePage([1, 2, 3], { from: 1, events: [9] }), [1, 9]); // the refresh re-reads a page
});

test('refresh only while running and the tab is visible', () => {
  assert.equal(shouldRefresh('running', false), true);
  assert.equal(shouldRefresh('running', true), false);
  assert.equal(shouldRefresh('finished', false), false);
  assert.equal(durationLabel(0.34), '0.34 s');
  assert.equal(durationLabel(184), '3 min 4 s');
});

test('the hunt route keeps run and task in the hash', () => {
  assert.equal(buildHash('hunt', null, { run: 'r1', task: 'T-a' }), '#/hunt?run=r1&task=T-a');
  const p = parseHash('#/hunt?run=r1&task=T-a');
  assert.equal(p.view, 'hunt');
  assert.deepEqual(p.params, { run: 'r1', task: 'T-a' });
});

test('timelineKey changes only when the timeline does', () => {
  const evs = [{ kind: 'exec', command: 'id', done: false }];
  const a = timelineKey('T-1', evs, { total: 1, next: null });
  assert.equal(a, timelineKey('T-1', [{ kind: 'exec', command: 'id', done: false }], { total: 1, next: null }));
  assert.notEqual(a, timelineKey('T-1', [{ kind: 'exec', command: 'id', done: true }], { total: 1, next: null }));
  assert.notEqual(a, timelineKey('T-2', evs, { total: 1, next: null }));
  assert.notEqual(a, timelineKey('T-1', evs, { total: 2, next: null }));
});
