// Pure rules of the evidence cards (finding-evidence). No DOM access: Node proves them
// (tests/js/evidence.test.mjs). The body of a response is untrusted target text: the cards put it
// in with textContent only, split by `highlightSegments` so the oracle's match can be marked.
export const BODY_SHOWN = 4096;
export const BODY_RECORDED = 65536; // what the recorder keeps of a body

// How a recorded body is described: the translation key and its values. `head` is what the answer
// carries (cut at 4 096 characters, or up to the recorded 64 KiB with `full=1`).
export function bodySize(body) {
  const len = body && body.len;
  if (!Number.isInteger(len)) return { key: 'proof_size_unknown', values: {} };
  if (body.truncated) return { key: 'proof_size_partial', values: { shown: fmt(Math.min(len, BODY_RECORDED)), total: fmt(len) } };
  return { key: 'proof_size_complete', values: { n: fmt(len) } };
}

// 65536 -> "65 536" (a thin space keeps the number readable in both languages)
export function fmt(n) {
  return String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ' ');
}

// The body as [{text, hit}] runs: `matches` are {start, end} offsets into `head` (from the server,
// which ran the oracle's own pattern). Overlaps and out of range offsets are clamped, never trusted.
export function highlightSegments(head, matches) {
  const text = typeof head === 'string' ? head : '';
  const spans = (matches || [])
    .map((m) => [Math.max(0, Math.min(text.length, m.start | 0)), Math.max(0, Math.min(text.length, m.end | 0))])
    .filter(([s, e]) => e > s)
    .sort((a, b) => a[0] - b[0]);
  const out = [];
  let at = 0;
  for (const [s, e] of spans) {
    const start = Math.max(s, at);
    if (e <= start) continue;
    if (start > at) out.push({ text: text.slice(at, start), hit: false });
    out.push({ text: text.slice(start, e), hit: true });
    at = e;
  }
  if (at < text.length) out.push({ text: text.slice(at), hit: false });
  return out;
}

// The chip after the state chip of a replayed hunter finding: "reproduced 3/3 · corroborated".
// Values come from the finding's own `poc`; null for any other finding. Never changes the state.
export function proofChip(poc) {
  if (!poc || poc.replayed !== true || !Number.isInteger(poc.runs)) return null;
  const oracle = poc.oracle && poc.oracle.result ? String(poc.oracle.result) : null;
  return { passed: poc.passed, runs: poc.runs, oracle };
}

// The quotes of the model's account that the recording does not hold.
export function missingQuotes(proof) {
  const items = proof && proof.quotes && Array.isArray(proof.quotes.items) ? proof.quotes.items : [];
  return items.filter((q) => q && q.state === 'not_found');
}

// The gaps to list: only those that apply to the finding's kind (door 3, decided on the server).
export function visibleGaps(evidence) {
  const gaps = evidence && Array.isArray(evidence.gaps) ? evidence.gaps : [];
  return gaps.filter((g) => g && g.applies).map((g) => String(g.code));
}

// One noise signal with its direction as a key and its weight: "points to noise (10)".
export function signalDirection(signal) {
  return { key: signal.effect === 'real' ? 'sig_points_real' : 'sig_points_noise', weight: signal.weight };
}

// The matches of one exchange (by role) among the oracle's matches.
export function matchesOf(proof, role) {
  const all = proof && proof.oracle && Array.isArray(proof.oracle.matches) ? proof.oracle.matches : [];
  return all.filter((m) => m.exchange === role);
}

// run1 -> "run 1", control, twin: the label of an exchange role.
export function roleLabel(role) {
  const m = /^run(\d+)$/.exec(String(role));
  return m ? { key: 'proof_role_run', values: { n: m[1] } } : { key: 'proof_role_' + role, values: {} };
}

// Only a code finding can have a code excerpt (sast, secret, iac); a chip without a kind
// asks for nothing. The assistant chip says "no code excerpt" only for kinds that can have one.
const CODE_KINDS = ['sast', 'secret', 'iac'];
export function canHaveExcerpt(kind) {
  return CODE_KINDS.includes(kind);
}

// The summary strings are built here from the recorded codes and fields, so each language words
// them itself. Each returns {key, values}, or null when only the server's own text can be shown.
export function verdictText(proof) {
  if (proof && proof.replayed === true && proof.reliability) return { key: 'proof_verdict_reproduced', values: { reliability: proof.reliability } };
  return null;
}

export function controlText(control) {
  if (!control) return null;
  if (control.timed_out) return { key: 'proof_control_timeout', values: {} };
  const known = Object.prototype.hasOwnProperty.call(control, 'exit');
  if (!known) return null;
  if (control.exit === null || control.exit === undefined) return { key: 'proof_control_noexit', values: {} };
  return { key: control.exit === 0 ? 'proof_control_passed' : 'proof_control_failed', values: { code: control.exit } };
}

export function twinText(twin) {
  if (!twin) return null;
  if (twin.skipped) return { key: 'proof_twin_skipped', values: { reason: twin.skipped } };
  const noExit = twin.exit === null || twin.exit === undefined;
  return { key: noExit ? 'proof_twin_noexit' : 'proof_twin_value', values: { value: twin.benign_value, exit: twin.exit } };
}

// A secret's verification as the tool recorded it; `null` is "not recorded", never inferred.
export function verificationKey(verified) {
  if (verified === true) return 'tool_verified';
  if (verified === false) return 'tool_not_verified';
  return 'tool_verification_unknown';
}

// The timeline of "How it was found" shows 50 steps, then 50 more per "Show more".
export const PAGE_STEPS = 50;
export function stepsShown(total, shown) {
  return Math.min(total, Math.max(PAGE_STEPS, shown));
}
export function moreSteps(total, shown) {
  return Math.min(total, shown + PAGE_STEPS);
}
