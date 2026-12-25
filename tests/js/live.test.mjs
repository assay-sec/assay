// live-logs S3 (criteria 34, 37, 38, 40, 43): the pure rules of the Live view, proved in Node.
import test from 'node:test';
import assert from 'node:assert/strict';

import {
  backoff, badgeFrom, countBatch, elapsed, endKey, isEnd, isExpired, liveNavParams, newerRun, shouldPoll, streamPath, TAIL_LINES,
  timelineBars, touchSource,
} from '../../src/assay/web/static/live-model.js';
import { mergeBatch, newStore } from '../../src/assay/web/static/logs-model.js';

test('backoff: 1 s, 2 s, 4 s and never more than 10 s', () => {
  assert.deepEqual([0, 1, 2, 3, 4, 5, 50].map(backoff), [1000, 2000, 4000, 8000, 10000, 10000, 10000]);
  assert.equal(backoff(-3), 1000);
});

test('backoff: a drop after 200 lines and 50 new ones leaves 250 lines, each seq once', () => {
  const store = newStore();
  const mk = (a, b) => Array.from({ length: b - a }, (_, i) => ({
    ts: '2026-11-20T14:00:00.000Z', seq: a + i + 1, source: 'semgrep', stream: 'stdout', level: 'info', line: 'l',
  }));
  mergeBatch(store, { source: 'semgrep', from: 0, next: 2000, lines: mk(0, 200) });
  // the reconnect resumes from the newest cursor, and the server may resend the last batch
  mergeBatch(store, { source: 'semgrep', from: 1900, next: 2500, lines: mk(190, 250) });
  assert.equal(store.lines.length, 250);
  assert.equal(new Set(store.lines.map((r) => r.seq)).size, 250);
});

test('elapsed: m:ss and h:mm:ss', () => {
  const t0 = '2026-11-20T14:00:00Z';
  const at = (s) => Date.parse(t0) + s * 1000;
  assert.equal(elapsed(t0, at(5)), '0:05');
  assert.equal(elapsed(t0, at(65)), '1:05');
  assert.equal(elapsed(t0, at(3723)), '1:02:03');
  assert.equal(elapsed('nope', at(1)), '');
  assert.equal(elapsed(t0, at(-10)), '0:00');
});

test('touch: a source seen in the stream gets a row, and batches count its lines', () => {
  const sources = [];
  touchSource(sources, 'semgrep', { status: 'done' });
  assert.equal(sources.length, 1);
  const batch = {
    source: 'gitleaks',
    lines: [{ ts: '2026-11-20T14:00:01.000Z' }, { ts: '2026-11-20T14:00:03.000Z' }],
  };
  const row = countBatch(sources, batch);
  assert.equal(sources.length, 2);
  assert.equal(row.lines, 2);
  assert.equal(row.started, '2026-11-20T14:00:01.000Z');
  assert.equal(row.ended, '2026-11-20T14:00:03.000Z');
  assert.equal(row.status, 'running');
  countBatch(sources, { source: 'gitleaks', lines: [{ ts: '2026-11-20T14:00:09.000Z' }] });
  assert.equal(row.lines, 3);
  assert.equal(row.ended, '2026-11-20T14:00:09.000Z');
});

test('timeline: one bar per source from its start to its end, failures marked', () => {
  const now = Date.parse('2026-11-20T14:00:10Z');
  const sources = [
    { source: 'semgrep', status: 'failed', started: '2026-11-20T14:00:00Z', ended: '2026-11-20T14:00:05Z' },
    { source: 'gitleaks', status: 'done', started: '2026-11-20T14:00:05Z', ended: '2026-11-20T14:00:10Z' },
    { source: 'trivy', status: 'running', started: '2026-11-20T14:00:05Z', ended: null },
    { source: 'zap', status: 'running', started: null, ended: null },
  ];
  const bars = timelineBars(sources, now);
  assert.deepEqual(bars.map((b) => b.source), ['semgrep', 'gitleaks', 'trivy']);
  assert.equal(bars[0].x, 0);
  assert.equal(bars[0].width, 50);
  assert.equal(bars[0].failed, true);
  assert.equal(bars[1].x, 50);
  assert.equal(bars[2].width, 50); // a running source reaches "now"
  assert.deepEqual(timelineBars([], now), []);
});

test('badge: only a running run lights it, and a hidden tab does not poll', () => {
  assert.deepEqual(badgeFrom({ run: 'r1', state: 'running' }), { on: true, n: 1 });
  assert.deepEqual(badgeFrom(null), { on: false, n: 0 });
  assert.deepEqual(badgeFrom({ run: 'r1', state: 'done' }), { on: false, n: 0 });
  assert.equal(shouldPoll(true), false);
  assert.equal(shouldPoll(false), true);
});

test('end: the state names and the stream path', () => {
  assert.equal(endKey('done'), 'live_ended_done');
  assert.equal(endKey('failed'), 'live_ended_failed');
  assert.equal(endKey('interrupted'), 'live_ended_interrupted');
  assert.equal(isEnd('running'), false);
  assert.equal(
    streamPath('2026-11-18T14-03-22Z', 'semgrep:10,gitleaks:0'),
    '/api/runs/2026-11-18T14-03-22Z/logs/stream?source=all&from=semgrep:10,gitleaks:0',
  );
});

// review P7: the shortest range of the timeline is one second, and the live tail is 1 000 lines.
test('timeline: a short span is drawn against a range of at least one second', () => {
  const only = [{ source: 'semgrep', status: 'done', started: '2026-11-20T14:00:00Z', ended: '2026-11-20T14:00:00.500Z' }];
  const bars = timelineBars(only, Date.parse('2026-11-20T14:00:09Z'));
  assert.deepEqual([bars[0].x, bars[0].width], [0, 50]);
  const instant = [{ source: 'semgrep', status: 'done', started: '2026-11-20T14:00:00Z', ended: '2026-11-20T14:00:00Z' }];
  assert.equal(timelineBars(instant, 0)[0].width, 0.8); // never invisible
});

test('tail: the Live view loads the last 1 000 lines of each source', () => {
  assert.equal(TAIL_LINES, 1000);
});

// review P12: a 401 means the session is gone, so the tab stops reconnecting.
test('end: only a 401 is an expired session, any other failure keeps retrying', () => {
  assert.equal(isExpired({ status: 401 }), true);
  for (const err of [{ status: 500 }, { status: 403 }, { status: 0 }, new Error('offline'), null, undefined]) {
    assert.equal(isExpired(err), false);
  }
});

// web-polish: the Live tab follows a new scan once its own run is finished.
test('follow: a running scan other than the shown run is the one to switch to', () => {
  assert.equal(newerRun({ run: 'B', state: 'running' }, 'A'), 'B');
  assert.equal(newerRun({ run: 'A', state: 'running' }, 'A'), null);
  assert.equal(newerRun({ run: 'B', state: 'done' }, 'A'), null);
  assert.equal(newerRun(null, 'A'), null);
});

test('follow: the nav click takes the running run and drops the old run filters', () => {
  const params = { run: 'A', source: 'semgrep', q: 'x' };
  assert.deepEqual(liveNavParams(params, { run: 'B', state: 'running' }), { run: 'B' });
  assert.deepEqual(liveNavParams(params, null), params);
  assert.deepEqual(liveNavParams(params, { run: 'B', state: 'interrupted' }), params);
});
