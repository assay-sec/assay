// Pure rules of the hunter lane (live-logs S4, criteria 49-51): the lines of the `hunter` source
// grouped into box commands with their outputs, tool calls, candidates (with the replays that
// settle them) and the progress of the engine. No DOM access, so Node proves them
// (tests/js/hunter.test.mjs); the lane puts what it gets from here into the page with textContent. A line with a kind the lane does not know is left to the common
// stream; nothing here throws on it.

export const OUT_SHOWN = 6; // output lines shown under a command
export const KEEP = 60; // commands, calls and replays kept in memory

export function newHunter() {
  return {
    lastSeq: 0,
    commands: [],
    calls: [],
    candidates: [],
    replays: [],
    progress: null,
    caps: null,
    pending: null, // a `box_exec` call whose command has not finished yet
  };
}

// The text of a JSON string whose quotes or ends were damaged: the usual escapes undone, so a
// script still reads as a script.
export function unescapeLoose(text) {
  const map = { n: '\n', t: '\t', r: '\r', '"': '"', '\\': '\\' };
  return String(text).replace(/\\([ntr"\\])/g, (_, c) => map[c]);
}

// `2026-11-20T14:03:22+00:00 exit=0 duration=0.12s command="curl -s host/login"` -> parts. The
// command is a JSON string: its `\n` are real newlines here, so a multi-line script reads as one.
export function parseCommand(line) {
  const m = /exit=(-?\d+) duration=([\d.]+)s command=(".*")\s*$/s.exec(String(line));
  if (!m) return { command: String(line), exit: null, duration: null };
  let command;
  try {
    command = JSON.parse(m[3]);
  } catch (e) {
    command = unescapeLoose(m[3].replace(/^"|"$/g, ''));
  }
  return { command, exit: Number(m[1]), duration: Number(m[2]) };
}

function parseArgs(args) {
  try {
    const value = JSON.parse(args);
    return value && typeof value === 'object' ? value : null;
  } catch (e) {
    return null;
  }
}

// A `box_exec` call and the `box_cmd` that follows it are the same command: the lane shows one
// block, with the tool name as its label. Anything else the call carried stays a tool call.
function flushPending(state) {
  if (!state.pending) return;
  state.calls.push({ name: state.pending.name, args: state.pending.args, ts: state.pending.ts });
  if (state.calls.length > KEEP) state.calls.shift();
  state.pending = null;
}

// `box_exec {"command": "id", "timeout_s": 30}` -> { name, args }.
export function parseCall(line) {
  const text = String(line);
  const cut = text.indexOf(' ');
  if (cut < 0) return { name: text, args: '' };
  return { name: text.slice(0, cut), args: text.slice(cut + 1) };
}

function findCandidate(state, id) {
  return state.candidates.find((c) => c.id === id);
}

// Adds one record. Returns true when the lane used it (a known kind).
export function feed(state, rec) {
  if (!rec || typeof rec !== 'object') return false;
  if (rec.seq > 0 && rec.seq <= state.lastSeq) return false; // a line seen before (reconnect)
  if (rec.seq > 0) state.lastSeq = rec.seq;
  const line = String(rec.line || '');
  switch (rec.kind) {
    case 'box_cmd': {
      const cmd = parseCommand(line);
      let tool = '';
      if (state.pending && state.pending.command.trim() === String(cmd.command).trim()) {
        tool = state.pending.name;
        state.pending = null;
      } else {
        flushPending(state);
      }
      state.commands.push({ ...cmd, tool, ts: rec.ts, outputs: [], more: 0 });
      if (state.commands.length > KEEP) state.commands.shift();
      return true;
    }
    case 'box_out': {
      const last = state.commands[state.commands.length - 1];
      if (!last) return true;
      if (last.outputs.length < OUT_SHOWN) last.outputs.push({ stream: rec.stream, line });
      else last.more += 1;
      return true;
    }
    case 'tool_call': {
      flushPending(state);
      const call = parseCall(line);
      const args = call.name === 'box_exec' ? parseArgs(call.args) : null;
      if (args && typeof args.command === 'string') {
        state.pending = { name: call.name, args: call.args, command: args.command, ts: rec.ts };
        return true;
      }
      state.calls.push({ ...call, ts: rec.ts });
      if (state.calls.length > KEEP) state.calls.shift();
      return true;
    }
    case 'candidate': {
      const m = /^candidate #(\d+) (\S+) (\S+)/.exec(line);
      if (m && !findCandidate(state, m[2])) {
        state.candidates.push({ number: Number(m[1]), id: m[2], state: m[3], reason: '' });
      }
      return true;
    }
    case 'replay': {
      const m = /^replay (\S+) (confirmed|discarded)(?:: (.*))?$/s.exec(line);
      if (!m) return true;
      let card = findCandidate(state, m[1]);
      if (!card) {
        card = { number: state.candidates.length + 1, id: m[1], state: 'needs_validation', reason: '' };
        state.candidates.push(card);
      }
      card.state = m[2] === 'confirmed' ? 'confirmed' : 'rejected';
      card.reason = m[3] || '';
      state.replays.push({ id: m[1], confirmed: m[2] === 'confirmed', reason: m[3] || '', ts: rec.ts });
      if (state.replays.length > KEEP) state.replays.shift();
      return true;
    }
    case 'driver': {
      const p = /progress: steps (\d+)\/(\d+), minutes ([\d.]+)\/([\d.]+)(?:, cost (.*))?/.exec(line);
      if (p) {
        state.progress = {
          steps: Number(p[1]), maxSteps: Number(p[2]), minutes: Number(p[3]), maxMinutes: Number(p[4]),
          cost: p[5] && p[5] !== 'unknown' ? p[5] : '',
        };
        return true;
      }
      const c = /^ceilings reached: (.*)$/.exec(line);
      if (c) state.caps = c[1];
      return true;
    }
    default:
      return false;
  }
}

export function hasHunter(sources) {
  return (sources || []).some((s) => s.source === 'hunter');
}
