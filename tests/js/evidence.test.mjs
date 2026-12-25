// finding-evidence S1 and S5 (criteria 3, 4, 6, 7, 22, 23): the pure rules of the evidence cards
// and the Proof card built from a recorded answer. A body is text: never HTML.
import test from 'node:test';
import assert from 'node:assert/strict';

import { installDom } from './fake-dom.mjs';
import { setStrings } from '../../src/assay/web/static/i18n.js';
import {
  bodySize, highlightSegments, matchesOf, missingQuotes, proofChip, roleLabel, signalDirection, visibleGaps,
} from '../../src/assay/web/static/evidence-model.js';
import { accountBlock, exchangesCard, proofCard } from '../../src/assay/web/static/evidence-card.js';

test('evidence body size says complete or partial', () => {
  assert.deepEqual(bodySize({ len: 994, truncated: false }), { key: 'proof_size_complete', values: { n: '994' } });
  assert.deepEqual(bodySize({ len: 210000, truncated: true, head: 'x' }).values, { shown: '65 536', total: '210 000' });
  assert.equal(bodySize({}).key, 'proof_size_unknown');
});

test('evidence highlight splits a body at the matches and clamps bad offsets', () => {
  const segs = highlightSegments('a SQLITE_ERROR b SQLITE_ERROR', [{ start: 2, end: 14 }, { start: 17, end: 29 }]);
  assert.deepEqual(segs.map((s) => [s.text, s.hit]), [
    ['a ', false], ['SQLITE_ERROR', true], [' b ', false], ['SQLITE_ERROR', true],
  ]);
  assert.deepEqual(highlightSegments('abc', []).map((s) => s.hit), [false]);
  assert.deepEqual(highlightSegments('abc', [{ start: -5, end: 99 }]).map((s) => s.text), ['abc']);
  assert.deepEqual(highlightSegments('abcdef', [{ start: 1, end: 4 }, { start: 3, end: 5 }]).map((s) => s.text), ['a', 'bcd', 'e', 'f']);
  assert.equal(highlightSegments('', [{ start: 0, end: 3 }]).length, 0);
});

test('evidence proof chip shows the replay of a hunter finding only', () => {
  const poc = { replayed: true, runs: 3, passed: 3, oracle: { result: 'corroborated' } };
  assert.deepEqual(proofChip(poc), { passed: 3, runs: 3, oracle: 'corroborated' });
  assert.equal(proofChip({ replayed: false, runs: 3 }), null);
  assert.equal(proofChip(undefined), null);
});

test('evidence gaps list only those that apply and signals say their direction', () => {
  const ev = { gaps: [{ code: 'no_source', applies: false }, { code: 'single_tool', applies: true }] };
  assert.deepEqual(visibleGaps(ev), ['single_tool']);
  assert.deepEqual(visibleGaps(null), []);
  assert.deepEqual(signalDirection({ effect: 'noise', weight: 10 }), { key: 'sig_points_noise', weight: 10 });
  assert.deepEqual(signalDirection({ effect: 'real', weight: 25 }), { key: 'sig_points_real', weight: 25 });
  assert.deepEqual(roleLabel('run2'), { key: 'proof_role_run', values: { n: '2' } });
  assert.equal(roleLabel('twin').key, 'proof_role_twin');
});

test('evidence quotes not found title the account as not verified', () => {
  setStrings({ account_title: 'Model\'s account', account_unverified: 'Model\'s account (not verified)' });
  installDom();
  const bad = { quotes: { items: [{ method: 'GET', path: '/x', state: 'not_found' }, { method: 'GET', path: '/y', state: 'found' }] }, account: { text: 'story' } };
  assert.equal(missingQuotes(bad).length, 1);
  const wrap = accountBlock(bad);
  assert.equal(wrap.byTag('h3')[0].textContent, 'Model\'s account (not verified)');
  assert.match(wrap.textContent, /GET \/x/);
  assert.doesNotMatch(wrap.textContent, /GET \/y/);
  const ok = accountBlock({ quotes: { items: [] }, account: { text: 'story' } });
  assert.equal(ok.byTag('h3')[0].textContent, 'Model\'s account');
  assert.equal(accountBlock({ quotes: null }, ''), null);
});

const EVIDENCE = {
  proof: {
    verdict: 'reproduced (full)', runs: 3, passed: 3,
    oracle: { check: 'sql_error_signature', result: 'corroborated', matches: [{ exchange: 'run1', start: 4, end: 16, excerpt: 'SQLITE_ERROR' }] },
    control: { summary: 'target stopped: PoC failed, exit 2' },
    twin: { benign_value: 'b17d', exit: 1, signature: 'absent' },
    exchanges: [
      { role: 'run1', method: 'GET', path: '/r', query: 'q=a%27', query_decoded: "q=a'", status: 500, resp_headers: { 'content-type': 'text/html' },
        resp_body: { head: '<h1>SQLITE_ERROR</h1><script>alert(1)</script>', len: 46, truncated: false, state: 'readable', cut: true } },
      { role: 'twin', method: 'GET', path: '/r', query: 'q=b17d', query_decoded: 'q=b17d', status: 200, resp_headers: {},
        resp_body: { head: '{"data":[]}', len: 11, truncated: false, state: 'readable', cut: false } },
    ],
    poc: { path: 'findings.run/hunt/pocs/x.sh', content: 'curl -s "$TARGET_URL/r?q=a%27"', truncated: false },
    replay_log: null,
  },
};

test('evidence proof card shows the values, marks the match and never renders a body', () => {
  setStrings({ proof_sig_absent: 'signature absent', proof_twin_value: 'benign value {value}, exit {exit}' });
  installDom();
  let asked = 0;
  const box = exchangesCard(EVIDENCE, () => { asked += 1; });
  const proof = proofCard(EVIDENCE, () => {});
  const text = box.textContent + proof.textContent;
  assert.ok(!proof.textContent.includes("q=a'")); // the exchanges moved to their own tab
  for (const needle of ['reproduced (full)', '3/3', 'sql_error_signature → corroborated', 'target stopped: PoC failed, exit 2', "q=a'", '500', 'signature absent']) {
    assert.ok(text.includes(needle), needle);
  }
  assert.ok(text.includes('<script>alert(1)</script>')); // shown as text
  assert.equal(box.byTag('script').length, 0);
  assert.equal(box.byTag('h1').length, 0);
  const marks = box.byTag('mark');
  assert.equal(marks.length, 1);
  assert.equal(marks[0].textContent, 'SQLITE_ERROR');
  assert.ok(proof.textContent.includes('proof_not_recorded')); // the replay log is missing: said so, the rest stays
  const showAll = box.byTag('button').find((b) => b.textContent.includes('proof_show_all'));
  showAll.click();
  assert.equal(asked, 1);
  assert.equal(matchesOf(EVIDENCE.proof, 'twin').length, 0);
});

test('evidence proof card is absent without a proof', () => {
  installDom();
  assert.equal(proofCard({ kind: 'sast' }, () => {}), null);
  assert.equal(proofCard(null, () => {}), null);
});

test('evidence note selector starts empty and Save is disabled until a value is chosen', async () => {
  setStrings({ note_choose: 'Choose…', note_save: 'Save note', status_accepted: 'accepted', status_false_positive: 'false positive' });
  installDom();
  const { noteCard } = await import('../../src/assay/web/static/finding-page.js');
  const ctx = { run: { id: 'r' }, api: async () => ({ status: 'accepted', text: 'x' }) };
  const box = noteCard(ctx, { id: 'f' }, null);
  const sel = box.byTag('select')[0];
  const save = box.byTag('button').find((b) => b.textContent.includes('Save note'));
  assert.equal(sel.value, '');
  assert.equal(sel.children[0].textContent, 'Choose…');
  assert.equal(save.disabled, true);
  sel.value = 'accepted';
  sel.dispatch('change');
  assert.equal(save.disabled, false);
  const withNote = noteCard(ctx, { id: 'f' }, { note: { status: 'false_positive', text: 'n' } });
  assert.equal(withNote.byTag('select')[0].value, 'false_positive');
});

test('evidence assistant chip asks for an excerpt only for kinds that can have one', async () => {
  const { canHaveExcerpt } = await import('../../src/assay/web/static/evidence-model.js');
  for (const kind of ['sast', 'secret', 'iac']) assert.equal(canHaveExcerpt(kind), true, String(kind));
  // the plan says only sast, secret and iac: a chip without a kind claims no excerpt
  for (const kind of [undefined, 'dast', 'image', 'sca', 'supply-chain', 'license']) assert.equal(canHaveExcerpt(kind), false, kind);
});

test('evidence timeline is collapsed, titled apart from the proof and pages at 50 steps', async () => {
  setStrings({ traj_title: "How it was found (model's steps; not proof)", traj_more: 'Show more ({n} left)', traj_no_task: 'no task recorded for this finding id' });
  installDom();
  const { trajectoryCard } = await import('../../src/assay/web/static/evidence-card.js');
  const { stepsShown, moreSteps } = await import('../../src/assay/web/static/evidence-model.js');
  assert.equal(stepsShown(120, 0), 50);
  assert.equal(stepsShown(10, 0), 10);
  assert.equal(moreSteps(120, 50), 100);
  assert.equal(moreSteps(120, 100), 120);
  const steps = Array.from({ length: 120 }, (_, i) => ({ n: i + 1, reasoning: i === 0 ? 'try <b>x</b>' : '', command: 'echo ' + i, exit_code: 0, duration_s: 0.1, stdout: 'out' + i, stderr: '' }));
  const box = trajectoryCard({ trajectory: { task: 'T-1', hypothesis: 'h', steps } });
  assert.equal(box.localName, 'details');
  assert.equal(box.getAttribute('open'), null);
  assert.equal(box.byTag('summary')[0].textContent, "How it was found (model's steps; not proof)");
  assert.equal(box.byClass('fp-step').length, 50);
  assert.equal(box.byTag('b').length, 0); // reasoning is text
  const more = box.byTag('button').find((b) => b.textContent.includes('70 left'));
  more.click();
  assert.equal(box.byClass('fp-step').length, 100);
  assert.equal(trajectoryCard({ trajectory: { task: null, steps: [], reason: 'no_task' } }).textContent.includes('no task recorded for this finding id'), true);
  assert.equal(trajectoryCard({}), null);
});

test('evidence tool card shows what the tool kept and links only official references', async () => {
  setStrings({ sec_tool: 'What {name} recorded', tool_no_record: 'no record for {name}' });
  installDom();
  const { toolCard } = await import('../../src/assay/web/static/evidence-card.js');
  const zap = toolCard({ tool: {
    name: 'zap', matched: true, plugin_id: '10020', confidence: 'Medium (Medium)', attack: "<script>x</script>", description: 'd', solution: 's',
    references: ['https://nvd.nist.gov/vuln/detail/CVE-2026-1', 'https://evil.test/x'],
  } }, () => {});
  assert.ok(zap.textContent.includes('What zap recorded'));
  assert.ok(zap.textContent.includes('<script>x</script>'));
  assert.equal(zap.byTag('script').length, 0);
  const anchors = zap.byTag('a');
  assert.equal(anchors.length, 1); // the allowlisted one only
  assert.ok(zap.textContent.includes('https://evil.test/x'));
  const none = toolCard({ tool: { name: 'nuclei', matched: false, stored_evidence: 'stored words' } }, () => {});
  assert.ok(none.textContent.includes('no record for nuclei') && none.textContent.includes('stored words'));
  assert.equal(toolCard({}, () => {}), null);
});

test('evidence reference label follows the id prefix', async () => {
  const { referenceKey, referenceList, intelBlock } = await import('../../src/assay/web/static/finding-model.js');
  assert.equal(referenceKey('CVE-2026-1'), 'ref_cve');
  assert.equal(referenceKey('GHSA-5mrr-rgp6-x4gr'), 'ref_ghsa');
  for (const id of ['DLA-1234-1', 'DSA-5000-1', 'RHSA-2026:1', 'whatever']) assert.equal(referenceKey(id), 'ref_advisory', id);
  assert.deepEqual(referenceList({ references: { cve: 'GHSA-5mrr-rgp6-x4gr', cwe: [] } }, null), [['ref_ghsa', 'GHSA-5mrr-rgp6-x4gr']]);
  const block = intelBlock({ intel: { status: 'found', canonical: 'CVE-1', published: '2018-07-01', modified: '2023-01-02', sources: [{ name: 'osv', fetched: '2026-12-09' }], cvss: [], links: [] } });
  assert.equal(block.published, '2018-07-01');
  assert.deepEqual(block.sources, ['osv 2026-12-09']);
});

test('evidence data flow lists each step as text and loads its code by index', async () => {
  setStrings({ sec_flow: 'Data flow', flow_view_code: 'View code' });
  installDom();
  const { flowCard } = await import('../../src/assay/web/static/evidence-card.js');
  const asked = [];
  const box = flowCard({ flow: [{ path: 'a.js', line: 6, message: 'req.query.id' }, { path: 'a.js', line: 7, message: '<b>sink</b>' }] },
    async (n) => { asked.push(n); return { start_line: 6, line: 7, lines: ['x', 'y'] }; });
  assert.ok(box.textContent.includes('a.js:6') && box.textContent.includes('req.query.id'));
  assert.equal(box.byTag('b').length, 0);
  const buttons = box.byTag('button');
  assert.equal(buttons.length, 2);
  buttons[1].click();
  await new Promise((r) => setTimeout(r, 0));
  assert.deepEqual(asked, [1]);
  assert.equal(box.byClass('hit').length, 1);
  assert.equal(flowCard({}, async () => ({})), null);
  assert.equal(flowCard({ flow: [] }, async () => ({})), null);
});

test('evidence secret and semgrep cards show fields, never a value', async () => {
  setStrings({ sec_tool: 'What {name} recorded', tool_not_verified: 'not verified' });
  installDom();
  const { toolCard } = await import('../../src/assay/web/static/evidence-card.js');
  const box = toolCard({ tool: { name: 'gitleaks', matched: true, rule: 'aws-access-token', path: 'c.ini', line: 1, commit: null, verified: false, description: 'AWS', entropy: 3.7 } }, () => {});
  for (const needle of ['aws-access-token', 'c.ini', 'not verified', 'AWS']) assert.ok(box.textContent.includes(needle), needle);
  const sg = toolCard({ tool: { name: 'semgrep', matched: true, rule: 'r', message: 'msg', matched_lines: 'app.use(x)', metavariables: { $X: 'x' } } }, () => {});
  assert.ok(sg.textContent.includes('app.use(x)') && sg.textContent.includes('$X = x'));
});

test('evidence summaries are built from codes so each language words them', async () => {
  const m = await import('../../src/assay/web/static/evidence-model.js');
  assert.deepEqual(m.verdictText({ replayed: true, reliability: 'full' }), { key: 'proof_verdict_reproduced', values: { reliability: 'full' } });
  assert.equal(m.verdictText({ replayed: false }), null);
  assert.equal(m.controlText({ exit: 2, timed_out: false }).key, 'proof_control_failed');
  assert.equal(m.controlText({ exit: 0 }).key, 'proof_control_passed');
  assert.equal(m.controlText({ exit: null, timed_out: false }).key, 'proof_control_noexit');
  assert.equal(m.controlText({ exit: null, timed_out: true }).key, 'proof_control_timeout');
  assert.equal(m.twinText({ benign_value: 'b', exit: 1 }).key, 'proof_twin_value');
  assert.equal(m.twinText({ benign_value: 'b', exit: null }).key, 'proof_twin_noexit');
  assert.equal(m.verificationKey(true), 'tool_verified');
  assert.equal(m.verificationKey(false), 'tool_not_verified');
  assert.equal(m.verificationKey(null), 'tool_verification_unknown');
  setStrings({ proof_control_failed: 'alvo parado: a PoC falhou, saída {code}', proof_verdict_reproduced: 'reproduzido ({reliability})' });
  installDom();
  const box = proofCard({ proof: { ...EVIDENCE.proof, replayed: true, reliability: 'full', control: { exit: 2, timed_out: false, summary: 'target stopped: PoC failed, exit 2' } } }, () => {});
  assert.ok(box.textContent.includes('alvo parado: a PoC falhou, saída 2'));
  assert.ok(box.textContent.includes('reproduzido (full)'));
});

test('evidence Show all repaints only the body it belongs to', async () => {
  setStrings({});
  installDom();
  const cut = (role, head) => ({ role, method: 'GET', path: '/r', query: '', query_decoded: '', status: 500, resp_headers: {}, resp_body: { head, len: 9000, truncated: false, state: 'readable', cut: true } });
  const ev = { proof: { ...EVIDENCE.proof, oracle: { check: 'x', result: 'y', matches: [] }, exchanges: [cut('run1', 'short1'), cut('run2', 'short2')] } };
  let asked = 0;
  const full = { proof: { exchanges: [{ ...cut('run1', 'LONG1'), resp_body: { head: 'LONG1', len: 9000, truncated: false, state: 'readable', cut: false } }, cut('run2', 'LONG2')] } };
  const box = exchangesCard(ev, () => { asked += 1; return Promise.resolve(full); });
  const [first, second] = box.byClass('fp-exchange');
  const secondBody = second.byClass('fp-body')[0];
  const before = secondBody.children.length;
  first.byTag('button').find((b) => b.textContent.includes('proof_show_all')).click();
  await new Promise((r) => setTimeout(r, 0));
  assert.equal(asked, 1);
  assert.ok(first.textContent.includes('LONG1'));
  assert.ok(!second.textContent.includes('LONG2')); // the other body is untouched
  assert.equal(secondBody.children.length, before);
  assert.equal(first.byTag('button').filter((b) => b.textContent.includes('proof_show_all')).length, 0);
});

test('evidence timeline asks for every step when the route sent only the last 50', async () => {
  setStrings({ traj_all: 'Show all {n} steps', traj_last: 'The last {shown} of {total} steps.' });
  installDom();
  const { trajectoryCard } = await import('../../src/assay/web/static/evidence-card.js');
  const mk = (from, to) => Array.from({ length: to - from + 1 }, (_, i) => ({ n: from + i, reasoning: '', command: 'c' + (from + i), exit_code: 0, duration_s: 1, stdout: '', stderr: '' }));
  const host = installDom();
  const box = trajectoryCard({ trajectory: { task: 'T', hypothesis: 'h', total: 70, steps: mk(21, 70) } }, () => Promise.resolve({ trajectory: { task: 'T', hypothesis: 'h', total: 70, steps: mk(1, 70) } }));
  host.appendChild(box);
  assert.ok(box.textContent.includes('The last 50 of 70 steps.'));
  box.byTag('button').find((b) => b.textContent === 'Show all 70 steps').click();
  await new Promise((r) => setTimeout(r, 0));
  const now = host.children[0];
  assert.equal(host.children.length, 1);
  assert.ok(now.textContent.includes('c1') && now.byClass('fp-step').length === 50); // paged by 50 again
});
