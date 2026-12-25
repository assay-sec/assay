// live-logs S4 (criteria 49, 50, 51): the pure rules of the hunter lane, proved in Node with the
// values of the plan.
import test from 'node:test';
import assert from 'node:assert/strict';

import {
  feed, hasHunter, newHunter, OUT_SHOWN, parseCall, parseCommand, unescapeLoose,
} from '../../src/assay/web/static/hunter-model.js';

const rec = (seq, kind, line, extra = {}) => ({
  ts: '2026-11-20T14:00:00.000Z', seq, source: 'hunter', stream: 'event', level: 'info', kind, line, ...extra,
});

test('commands: a box_cmd gets its box_out lines under it', () => {
  const state = newHunter();
  const cmd = '2026-11-20T14:00:00+00:00 exit=0 duration=0.12s command="curl -s -X POST http://t/login"';
  feed(state, rec(1, 'box_cmd', cmd));
  feed(state, rec(2, 'box_out', '{"token": "[REDACTED]"}', { stream: 'stdout' }));
  feed(state, rec(3, 'box_out', 'HTTP 200', { stream: 'stderr' }));
  assert.equal(state.commands.length, 1);
  assert.equal(state.commands[0].command, 'curl -s -X POST http://t/login');
  assert.equal(state.commands[0].exit, 0);
  assert.deepEqual(state.commands[0].outputs.map((o) => o.line), ['{"token": "[REDACTED]"}', 'HTTP 200']);
  assert.equal(state.commands[0].outputs[1].stream, 'stderr');
});

test('commands: long outputs keep a count of what was left out', () => {
  const state = newHunter();
  feed(state, rec(1, 'box_cmd', 'exit=1 duration=1s command="ls"'));
  for (let i = 0; i < 10; i += 1) feed(state, rec(2 + i, 'box_out', 'row ' + i, { stream: 'stdout' }));
  assert.equal(state.commands[0].outputs.length, OUT_SHOWN);
  assert.equal(state.commands[0].more, 10 - OUT_SHOWN);
  assert.deepEqual(parseCommand('no pattern here'), { command: 'no pattern here', exit: null, duration: null });
});

test('tool calls: the name and the arguments, as masked by the server', () => {
  assert.deepEqual(parseCall('box_exec {"command": "id", "timeout_s": 30}'), {
    name: 'box_exec', args: '{"command": "id", "timeout_s": 30}',
  });
  assert.deepEqual(parseCall('target_restart'), { name: 'target_restart', args: '' });
  const state = newHunter();
  assert.equal(feed(state, rec(1, 'tool_call', 'target_restart {}')), true);
  assert.equal(state.calls[0].name, 'target_restart');
});

test('candidates: a card becomes confirmed when a confirmed replay of it arrives', () => {
  const state = newHunter();
  feed(state, rec(1, 'candidate', 'candidate #1 c1 needs_validation'));
  assert.equal(state.candidates[0].state, 'needs_validation');
  feed(state, rec(2, 'replay', 'replay c1 confirmed'));
  assert.equal(state.candidates[0].state, 'confirmed');
  feed(state, rec(3, 'candidate', 'candidate #2 c2 needs_validation'));
  feed(state, rec(4, 'replay', 'replay c2 discarded: not reproduced', { level: 'warn' }));
  assert.equal(state.candidates[1].state, 'rejected');
  assert.equal(state.candidates[1].reason, 'not reproduced');
  assert.equal(state.replays.length, 2);
  assert.equal(state.replays[0].confirmed, true);
  assert.equal(state.replays[1].confirmed, false);
});

test('progress: steps, minutes and cost come from the driver lines; ceilings are noted', () => {
  const state = newHunter();
  feed(state, rec(1, 'driver', 'progress: steps 3/20, minutes 1.5/15, cost $0.1200'));
  assert.deepEqual(state.progress, { steps: 3, maxSteps: 20, minutes: 1.5, maxMinutes: 15, cost: '$0.1200' });
  feed(state, rec(2, 'driver', 'progress: steps 4/20, minutes 2.0/15, cost unknown'));
  assert.equal(state.progress.cost, '');
  assert.equal(state.caps, null);
  feed(state, rec(3, 'driver', 'ceilings reached: steps', { level: 'warn' }));
  assert.equal(state.caps, 'steps');
});

test('unknown kinds are ignored without an error, and a repeated seq is not fed twice', () => {
  const state = newHunter();
  assert.equal(feed(state, rec(1, 'new_kind_from_the_future', 'whatever')), false);
  assert.equal(feed(state, { seq: 2, line: 'no kind at all' }), false);
  assert.equal(feed(state, null), false);
  assert.equal(feed(state, rec(3, 'tool_call', 'a {}')), true);
  assert.equal(feed(state, rec(3, 'tool_call', 'a {}')), false);
  assert.equal(state.calls.length, 1);
  assert.equal(hasHunter([{ source: 'semgrep' }]), false);
  assert.equal(hasHunter([{ source: 'hunter' }]), true);
});

// review P11: a multi-line command reads as a script, once.
test('commands: a multi-line shell command keeps its real newlines', () => {
  const script = 'TOKEN=$(curl -s http://t/login)\necho "$TOKEN" | cut -d. -f2\njq -r .email <<< "$X"';
  const line = '2026-11-20T14:00:00+00:00 exit=0 duration=1.50s command=' + JSON.stringify(script);
  const parsed = parseCommand(line);
  assert.equal(parsed.command, script);
  assert.equal(parsed.command.split('\n').length, 3);
  assert.equal(parsed.exit, 0);
  // damaged quoting (an old masking) still reads as a script
  const damaged = 'exit=0 duration=1s command="curl -H \\"A: b\\"\\nid"';
  assert.equal(parseCommand(damaged).command, 'curl -H "A: b"\nid');
  assert.equal(unescapeLoose('a\\nb\\\\c'), 'a\nb\\c');
});

test('commands: the box_exec call and its box_cmd are one block with the tool as a label', () => {
  const state = newHunter();
  const script = 'id\nuname -a';
  feed(state, rec(1, 'tool_call', 'box_exec ' + JSON.stringify({ command: script, timeout_s: 30 })));
  assert.equal(state.calls.length, 0); // not a second copy of the command
  assert.equal(state.pending.command, script);
  feed(state, rec(2, 'box_cmd', 'exit=0 duration=0.1s command=' + JSON.stringify(script)));
  assert.equal(state.pending, null);
  assert.equal(state.commands.length, 1);
  assert.equal(state.commands[0].tool, 'box_exec');
  assert.equal(state.calls.length, 0);
});

test('commands: a call that never ran, and the other tools, stay tool calls', () => {
  const state = newHunter();
  feed(state, rec(1, 'tool_call', 'box_exec ' + JSON.stringify({ command: 'rm -rf /', timeout_s: 5 })));
  feed(state, rec(2, 'tool_call', 'target_restart {}')); // the first one was refused: no box_cmd
  assert.deepEqual(state.calls.map((c) => c.name), ['box_exec', 'target_restart']);
  feed(state, rec(3, 'box_cmd', 'exit=0 duration=0.1s command="ls"')); // another command
  assert.equal(state.commands[0].tool, '');
  assert.equal(state.calls.length, 2);
  feed(state, rec(4, 'tool_call', 'box_exec {"command": "cut'));  // cut by the writer: not parseable
  assert.equal(state.calls.length, 3);
});
