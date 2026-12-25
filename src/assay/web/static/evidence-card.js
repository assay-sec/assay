// The Proof card of the finding page (finding-evidence): what the run recorded that proves the
// finding, from GET /api/runs/<run>/findings/<id>/evidence. Every text, a response body included,
// goes in with textContent; nothing here assigns HTML, a link or a style, and a body is never
// rendered. "Show all" asks the route again with full=1 (up to the recorded 64 KiB) and repaints
// only the body it belongs to; `onShowAll()` returns a promise of the full answer.
import { add, button, card, clear, h } from './dom.js';
import { officialAnchor } from './official-link.js';
import { t } from './i18n.js';
import { codeFailure, codeLookup } from './code-lookup-model.js';
import {
  bodySize, controlText, highlightSegments, matchesOf, missingQuotes, moreSteps, roleLabel, stepsShown, twinText,
  verdictText, verificationKey,
} from './evidence-model.js';

function scrollBox(cls) {
  const box = h('div', cls + ' fp-scroll');
  box.tabIndex = 0;
  return box;
}

function row(list, key, node) {
  add(list, h('dt', null, t(key)), node);
}

// A block of text with the oracle's matches marked (<mark>), plain text otherwise.
function markedText(head, matches) {
  const pre = h('pre', null);
  for (const seg of highlightSegments(head, matches)) {
    add(pre, seg.hit ? h('mark', 'fp-hit', seg.text) : document.createTextNode(seg.text));
  }
  return pre;
}

function copyButton(text) {
  const b = button(t('proof_copy'), { cls: 'btn small' });
  b.addEventListener('click', () => {
    if (typeof navigator !== 'undefined' && navigator.clipboard) {
      navigator.clipboard.writeText(text).then(() => { b.querySelector('.btn-text').textContent = t('proof_copied'); });
    }
  });
  return b;
}

function notRecorded() {
  return h('p', 'muted', t('proof_not_recorded'));
}

function summary(proof) {
  const list = h('dl', 'fp-facts fp-proof-facts');
  const oracle = proof.oracle || {};
  const vt = verdictText(proof);
  const verdict = vt ? t(vt.key, vt.values) : (proof.verdict || t('proof_not_recorded'));
  row(list, 'proof_verdict', h('dd', 'mono', Number.isInteger(proof.runs) ? verdict + ' · ' + proof.passed + '/' + proof.runs : verdict));
  if (oracle.check) {
    const label = oracle.check + ' → ' + (oracle.result || '-');
    row(list, 'proof_oracle', h('dd', 'mono', label));
    const all = oracle.matches || [];
    // every run prints the same signature: list the first run's, each body marks its own
    for (const m of all.filter((x) => x.exchange === (all[0] || {}).exchange)) {
      row(list, 'proof_match', h('dd', 'mono', t('proof_match_at', { exchange: roleText(m.exchange), start: m.start, end: m.end }) + ': ' + m.excerpt));
    }
  }
  const ct = controlText(proof.control);
  const controlLine = ct ? t(ct.key, ct.values) : (proof.control && proof.control.summary) || t('proof_not_recorded');
  row(list, 'proof_control', h('dd', 'mono', controlLine));
  const twin = proof.twin;
  const tt = twinText(twin);
  let twinLine = tt ? t(tt.key, tt.values) : t('proof_not_recorded');
  if (twin && !twin.skipped) {
    if (twin.signature === 'absent') twinLine += ' · ' + t('proof_sig_absent');
    else if (twin.signature === 'present') twinLine += ' · ' + t('proof_sig_present');
  }
  row(list, 'proof_twin', h('dd', 'mono', twinLine));
  return list;
}

function roleText(role) {
  const l = roleLabel(role);
  return t(l.key, l.values);
}

function exchange(proof, e, onShowAll) {
  const box = h('details', 'fp-exchange');
  box.open = e.role === 'run1' || e.role === 'twin' || e.role === 'control';
  const sum = h('summary', 'fp-exchange-head');
  add(sum, h('strong', null, roleText(e.role)), h('span', 'mono', ' ' + e.method + ' ' + e.path + (e.query ? '?' + e.query : '')),
    h('span', 'badge', String(e.status)));
  add(box, sum);
  const facts = h('dl', 'fp-facts');
  if (e.query) {
    row(facts, 'proof_query_raw', h('dd', 'mono', e.query));
    row(facts, 'proof_query_decoded', h('dd', 'mono', e.query_decoded));
  }
  if (e.req_body_head) row(facts, 'proof_req_body', h('dd', 'mono', e.req_body_head));
  if (e.req_has_credentials) row(facts, 'proof_req_credentials', h('dd', null, t('proof_req_credentials_note')));
  add(box, facts);
  const names = Object.keys(e.resp_headers || {});
  if (names.length) {
    const hdr = h('dl', 'fp-facts fp-headers');
    for (const name of names) add(hdr, h('dt', 'mono', name), h('dd', 'mono', e.resp_headers[name]));
    add(box, h('h4', 'fp-sub', t('proof_resp_headers')), hdr);
  }
  add(box, h('p', 'muted fp-hint', t('proof_req_headers_note')));
  const holder = h('div', 'fp-body');
  const paint = (ex, more) => {
    clear(holder);
    const size = bodySize(ex.resp_body);
    add(holder, h('h4', 'fp-sub', t('proof_resp_body')), h('p', 'muted fp-hint', t(size.key, size.values) + ' · ' + ex.resp_body.state));
    if (ex.resp_body.head) add(holder, add(scrollBox('fp-evidence mono'), markedText(ex.resp_body.head, matchesOf(proof, ex.role))));
    if (more && ex.resp_body.cut) {
      const b = button(t('proof_show_all'), { cls: 'btn small', onClick: () => {
        b.disabled = true;
        Promise.resolve(onShowAll()).then((full) => {
          const again = full && full.proof && (full.proof.exchanges || []).find((x) => x.role === ex.role);
          if (again) paint(again, false);
          else b.disabled = false;
        });
      } });
      add(holder, b);
    }
  };
  paint(e, true);
  add(box, holder);
  return box;
}

function textBlock(titleKey, part) {
  const wrap = h('div', 'fp-proof-block');
  add(wrap, h('h3', 'fp-sub', t(titleKey)));
  if (!part) return add(wrap, notRecorded());
  add(wrap, h('p', 'muted fp-hint mono', part.path + (part.truncated ? ' · ' + t('proof_cut') : '')));
  add(wrap, add(scrollBox('fp-evidence mono'), h('pre', null, part.content)));
  if (titleKey === 'proof_poc') add(wrap, copyButton(part.content));
  return wrap;
}

// The finished card for one answer; `onShowAll` loads the same answer with full=1.
export function proofCard(evidence, onShowAll) {
  const proof = evidence && evidence.proof;
  if (!proof) return null;
  const box = card(null, 'fp-card fp-proof-card');
  add(box, h('h2', 'fp-heading', t('sec_proof')));
  add(box, summary(proof));
  add(box, textBlock('proof_poc', proof.poc), textBlock('proof_replay_log', proof.replay_log));
  return box;
}

// The recorded HTTP exchanges of the proof (the Exchanges tab); null when none were recorded.
export function exchangesCard(evidence, onShowAll) {
  const proof = evidence && evidence.proof;
  const exchanges = (proof && proof.exchanges) || [];
  if (!exchanges.length) return null;
  const box = card(null, 'fp-card fp-exchanges-card');
  add(box, h('h2', 'fp-heading', t('proof_exchanges')));
  for (const e of exchanges) add(box, exchange(proof, e, onShowAll));
  return box;
}

// The model's own paragraph, apart from the proof: "(not verified)" with the quotes the recording
// does not hold; plain "Model's account" when no quote has a problem.
export function accountBlock(proof, fallbackText) {
  const text = proof && proof.account ? proof.account.text : fallbackText;
  if (!text) return null;
  const missing = missingQuotes(proof);
  const wrap = h('div', 'fp-account');
  add(wrap, h('h3', 'fp-sub', t(missing.length ? 'account_unverified' : 'account_title')));
  add(wrap, add(scrollBox('fp-evidence mono'), h('pre', null, text)));
  if (missing.length) {
    const list = h('ul', 'fp-quotes-missing');
    for (const q of missing) add(list, h('li', 'mono', q.method + ' ' + q.path));
    add(wrap, h('p', 'muted', t('quotes_missing')), list);
  }
  return wrap;
}

function stepBox(step) {
  const box = h('div', 'fp-step');
  const meta = [t('traj_step', { n: step.n })];
  if (step.exit_code !== null && step.exit_code !== undefined) meta.push(t('traj_exit', { code: step.exit_code }));
  if (typeof step.duration_s === 'number') meta.push(t('traj_duration', { s: step.duration_s }));
  if (step.truncated) meta.push(t('proof_cut'));
  add(box, h('p', 'fp-step-meta muted', meta.join(' · ')));
  if (step.reasoning) add(box, h('p', 'fp-step-say', step.reasoning));
  if (step.command) add(box, add(scrollBox('fp-evidence mono'), h('pre', null, step.command)));
  for (const key of ['stdout', 'stderr']) {
    if (!step[key]) continue;
    const out = h('details', 'fp-step-out');
    add(out, h('summary', null, t('traj_' + key)), add(scrollBox('fp-evidence mono'), h('pre', null, step[key])));
    add(box, out);
  }
  return box;
}

// "How it was found": the model's steps, collapsed, visibly apart from the Proof card. 50 steps at
// a time; the CLI prints them all with --full.
export function trajectoryCard(evidence, onAllSteps) {
  const tr = evidence && evidence.trajectory;
  if (!tr) return null;
  const box = h('details', 'card fp-card fp-trajectory');
  add(box, h('summary', 'fp-heading', t('traj_title')));
  if (!tr.task) {
    add(box, h('p', 'muted', t(tr.reason === 'not_recorded' ? 'proof_not_recorded' : 'traj_no_task')));
    return box;
  }
  add(box, h('p', 'muted mono', t('traj_task', { task: tr.task })));
  if (tr.hypothesis) add(box, h('p', 'fp-step-say', tr.hypothesis));
  const list = h('div', 'fp-steps');
  const more = h('div', 'fp-steps-more');
  let shown = 0;
  const paint = (upto) => {
    for (let i = shown; i < upto; i += 1) add(list, stepBox(tr.steps[i]));
    shown = upto;
    clear(more);
    if (shown < tr.steps.length) {
      add(more, button(t('traj_more', { n: tr.steps.length - shown }), { cls: 'btn small', onClick: () => paint(moreSteps(tr.steps.length, shown)) }));
    }
  };
  const total = Number.isInteger(tr.total) ? tr.total : tr.steps.length;
  if (total > tr.steps.length) { // the route sent the last 50: one click asks for every step
    const note = h('p', 'muted fp-hint', t('traj_last', { shown: tr.steps.length, total }));
    const all = button(t('traj_all', { n: total }), { cls: 'btn small', onClick: () => {
      all.disabled = true;
      Promise.resolve(onAllSteps && onAllSteps()).then((full) => {
        const again = full && full.trajectory;
        if (again && again.steps && again.steps.length > tr.steps.length) {
          const next = trajectoryCard({ trajectory: again });
          box.parentNode.insertBefore(next, box);
          box.parentNode.removeChild(box);
          next.open = true;
        } else all.disabled = false;
      });
    } });
    add(box, note, all);
  }
  paint(stepsShown(tr.steps.length, 0));
  add(box, list, more);
  return box;
}

function sizedBlock(titleKey, field, part, onShowAll) {
  const wrap = h('div', 'fp-proof-block');
  add(wrap, h('h3', 'fp-sub', t(titleKey)));
  if (!part || !part.head) return add(wrap, notRecorded());
  const holder = h('div', 'fp-body');
  const paint = (p, more) => {
    clear(holder);
    add(holder, add(scrollBox('fp-evidence mono'), h('pre', null, p.head)));
    if (more && p.cut) {
      const b = button(t('proof_show_all'), { cls: 'btn small', onClick: () => {
        b.disabled = true;
        Promise.resolve(onShowAll()).then((full) => {
          const again = full && full.tool && full.tool[field];
          if (again && again.head) paint(again, false);
          else b.disabled = false;
        });
      } });
      add(holder, b);
    }
  };
  paint(part, true);
  return add(wrap, holder);
}

function plainBlock(titleKey, text, copy) {
  const wrap = h('div', 'fp-proof-block');
  add(wrap, h('h3', 'fp-sub', t(titleKey)));
  add(wrap, add(scrollBox('fp-evidence mono'), h('pre', null, text)));
  if (copy) add(wrap, copyButton(text));
  return wrap;
}

function toolFacts(tool) {
  const list = h('dl', 'fp-facts');
  const put = (key, value) => {
    if (value !== null && value !== undefined && value !== '') row(list, key, h('dd', 'mono', String(value)));
  };
  if (tool.name === 'nuclei') {
    put('tool_template', tool.template_id);
    put('tool_matcher', tool.matcher_name);
    put('tool_matched_at', tool.matched_at);
  } else if (tool.name === 'zap') {
    put('tool_plugin', tool.plugin_id);
    put('tool_confidence', tool.confidence);
    put('tool_attack', tool.attack);
    put('tool_evidence', tool.evidence);
    put('tool_other_info', tool.other_info);
  } else if (tool.name === 'sqlmap') {
    put('tool_param', tool.parameter);
    put('tool_dbms', tool.dbms);
    for (const tech of tool.techniques || []) put('tool_technique', tech.type + ': ' + tech.payload);
  } else if (tool.name === 'semgrep') {
    put('tool_rule', tool.rule);
    put('tool_message', tool.message);
    for (const [name, value] of Object.entries(tool.metavariables || {})) put('tool_metavar', name + ' = ' + value);
  } else if (tool.name === 'gitleaks' || tool.name === 'trufflehog') {
    put('tool_rule', tool.rule);
    put('tool_path', tool.path);
    put('tool_line', tool.line);
    put('tool_commit', tool.commit);
    put('tool_verification', t(verificationKey(tool.verified)));
    put('tool_verification_error', tool.verification_error);
    put('tool_description', tool.description);
    put('tool_entropy', tool.entropy);
  } else if (tool.name === 'dalfox') {
    put('tool_param', tool.parameter);
    put('tool_dalfox_state', tool.state ? t('tool_dalfox_' + tool.state) : null);
    put('tool_payload', tool.payload);
  }
  return list;
}

// What the DAST tool itself kept (Nuclei, ZAP, sqlmap, dalfox), matched to the finding; when the
// tool's file holds no record for it, the finding's stored text is shown and the card says so.
export function toolCard(evidence, onShowAll) {
  const tool = evidence && evidence.tool;
  if (!tool) return null;
  const box = card(null, 'fp-card fp-tool-card');
  add(box, h('h2', 'fp-heading', t('sec_tool', { name: tool.name })));
  if (!tool.matched) {
    add(box, h('p', 'muted', t('tool_no_record', { name: tool.name })));
    if (tool.stored_evidence) add(box, plainBlock('tool_stored', tool.stored_evidence, false));
    return box;
  }
  add(box, toolFacts(tool));
  if (tool.name === 'zap') {
    for (const key of ['description', 'solution']) {
      if (tool[key]) add(box, h('h3', 'fp-sub', t('tool_' + key)), h('p', 'fp-step-say', tool[key]));
    }
    if ((tool.references || []).length) {
      const refs = h('ul', 'fp-quotes-missing');
      for (const url of tool.references) {
        // an anchor only on the official-link allowlist; any other URL stays text
        add(refs, add(h('li', 'mono'), officialAnchor({ kind: 'ref', id: url, url }, 'fp-intel-link') || document.createTextNode(url)));
      }
      add(box, h('h3', 'fp-sub', t('tool_references')), refs);
    }
  }
  if (tool.name === 'semgrep' && tool.matched_lines) add(box, plainBlock('tool_matched_lines', tool.matched_lines, false));
  if (tool.name === 'nuclei') {
    add(box, sizedBlock('tool_request', 'request', tool.request, onShowAll), sizedBlock('tool_response', 'response', tool.response, onShowAll));
    if (tool.curl_command) add(box, plainBlock('tool_curl', tool.curl_command, true));
  }
  if ((tool.name === 'sqlmap' || tool.name === 'dalfox') && tool.poc) {
    add(box, h('p', 'muted fp-hint mono', tool.poc.path + (tool.poc.truncated ? ' · ' + t('proof_cut') : '')), plainBlock('proof_poc', tool.poc.content, true));
  }
  return box;
}

// The data flow of a CodeQL finding, source to sink. A step is text; its code comes from the code
// route by the step's index (the server reads the path from its own SARIF), never by a path from
// here. `fetchStep(n)` returns the excerpt of the route.
export function flowCard(evidence, fetchStep) {
  const flow = evidence && Array.isArray(evidence.flow) ? evidence.flow : null;
  if (!flow || !flow.length) return null;
  const box = card(null, 'fp-card fp-flow-card');
  add(box, h('h2', 'fp-heading', t('sec_flow')));
  const list = h('ol', 'fp-flow');
  flow.forEach((step, n) => {
    const li = h('li', 'fp-flow-step');
    const place = step.path + ':' + step.line;
    const code = h('div', 'fp-flow-code');
    const view = button(t('flow_view_code'), { cls: 'btn small', onClick: () => {
      view.disabled = true;
      fetchStep(n).then((ex) => {
        clear(code);
        const lookup = codeLookup(ex);
        if (lookup.show === 'message') { // not available: an answer, not an error
          add(code, h('p', 'muted', t(lookup.key)));
          view.disabled = false;
          return;
        }
        const body = scrollBox('fp-code');
        ex.lines.forEach((text, i) => {
          const no = ex.start_line + i;
          const line = h('div', 'code-line' + (no === ex.line ? ' hit' : ''));
          add(line, h('span', 'code-no', no), h('span', 'code-text', text));
          add(body, line);
        });
        add(code, body);
      }).catch((e) => {
        clear(code);
        const why = codeFailure(e, 'code_none');
        add(code, h('p', 'muted', t(why.key, { reason: why.reason })));
        view.disabled = false;
      });
    } });
    add(li, h('span', 'mono', place), h('span', 'fp-step-say', ' ' + (step.message || '')), view, code);
    add(list, li);
  });
  add(box, list);
  return box;
}
