// The page of one finding (web-redesign S4): title and badges, description and facts, evidence, the
// code around it, the fix, references, the note editor, other findings of the same rule and the
// history across runs. The finding comes from GET /api/runs/<run>/findings/<id>, the group (fix,
// guide) from the report data, the code from the confined code route. Every text goes in with
// textContent; nothing here assigns a link, a style or HTML.
import { add, button, card, clear, h, notice } from './dom.js';
import { icon } from './icons.js';
import { officialAnchor } from './official-link.js';
import { t } from './i18n.js';
import { codeFailure, codeLookup } from './code-lookup-model.js';
import { copyText } from './format.js';
import { createTabs } from './finding-tabs.js';
import { teachingSections } from './finding-details-model.js';
import { teachingBlock } from './finding-details.js';
import { shortDate } from './shell-model.js';
import { openRemoveDialog, openSuppressDialog } from './suppress-dialog.js';
import { isExpired } from './suppress-model.js';
import { attackMapCard } from './attackmap-card.js';
import { accountBlock, exchangesCard, flowCard, proofCard, toolCard, trajectoryCard } from './evidence-card.js';
import { proofChip, signalDirection, visibleGaps } from './evidence-model.js';
import {
  evidenceBlock, evidenceNotes, evidenceText, proofText, excerptLines, factsOf, findGroup, intelBlock, intelEmpty, isBackKey, longTimeline, referenceList,
  timelineRows, wantsCode,
} from './finding-model.js';
import { stateLabel } from './state-label.js';

function section(titleKey, cls) {
  const box = card(null, 'fp-card ' + (cls || ''));
  add(box, h('h2', 'fp-heading', t(titleKey)));
  return box;
}

function scrollBox(cls) {
  const box = h('div', cls + ' fp-scroll');
  box.tabIndex = 0; // a long block scrolls inside, reachable with Tab
  return box;
}

export function badges(f, group) {
  const row = h('div', 'fp-badges');
  const sev = h('span', 'badge badge-sev sev-' + f.severity);
  add(sev, h('i', 'dot'), h('span', null, t('severity_' + f.severity)));
  add(row, sev, h('span', 'state-chip state-' + f.state, stateLabel(f.state)),
    h('span', 'badge', t('kind_' + f.kind)));
  const chip = proofChip(f.poc);
  if (chip) { // display only: the state above is the model's, never changed by the replay (AD-324)
    const oracle = chip.oracle ? ' · ' + (t('oracle_' + chip.oracle) === 'oracle_' + chip.oracle ? chip.oracle : t('oracle_' + chip.oracle)) : '';
    add(row, h('span', 'badge badge-proof', t('proof_chip', { passed: chip.passed, runs: chip.runs }) + oracle));
  }
  const tools = (f.sources || []).map((s) => s.tool);
  for (const tool of Array.from(new Set(tools)).sort()) add(row, h('span', 'badge badge-tool', tool));
  if (f.rule_id) add(row, h('code', 'badge badge-rule', f.rule_id));
  return row;
}

function descriptionCard(f) {
  const box = section('sec_details', 'fp-desc');
  const lead = typeof f.description === 'string' ? f.description.trim() : '';
  if (lead && lead !== f.title) add(box, h('p', 'fp-lead', lead)); // the title is the heading already
  const facts = factsOf(f);
  if (facts.length) {
    const list = h('dl', 'fp-facts');
    for (const [key, value] of facts) add(list, h('dt', null, t(key)), h('dd', 'mono', value));
    add(box, list);
  }
  const meta = h('dl', 'fp-facts fp-meta');
  add(meta, h('dt', null, t('meta_id')), h('dd', 'mono', f.id));
  if (f.rule_id) add(meta, h('dt', null, t('meta_rule')), h('dd', 'mono', f.rule_id));
  add(box, meta);
  return box;
}

// The advisory block computed by code (grounding S4): a chip with the status, the confidence and
// the gaps in words. Words only; it carries no verdict and feeds nothing.
function groundingBlock(f, ev) {
  const wrap = h('div', 'fp-ground');
  const block = evidenceBlock(f);
  if (!block) return wrap; // what to say about a missing block is `evidenceNotes`'s call

  const row = h('div', 'fp-ground-row');
  add(row, h('span', 'badge fp-ev-chip ev-' + block.status, t('ev_chip', { status: block.status })),
    h('span', 'badge', t('ev_confidence', { level: block.confidence })));
  add(wrap, row);
  const gaps = ev ? visibleGaps(ev) : [];
  if (gaps.length) { // only the gaps that apply to the kind (the server decides: evidence.gaps)
    add(wrap, h('p', 'fp-sub', t('ev_gaps')));
    const list = h('ul', 'fp-gaps');
    for (const g of gaps) add(list, h('li', null, t('gap_' + g) === 'gap_' + g ? g : t('gap_' + g)));
    add(wrap, list);
  }
  add(wrap, h('p', 'muted fp-hint', t('ev_note')));
  return wrap;
}

// The card of the tool's or the model's own text with the advisory block. `paint(ev)` fills what
// depends on the evidence answer: the gaps that apply to the kind, the model's account titled
// "(not verified)" when its quotes are not in the recording. Without an answer it shows the text.
export function evidenceCard(f, occ) {
  const box = section('sec_evidence');
  const body = h('div', 'fp-evidence-body');
  add(box, body);
  const paint = (ev) => {
    clear(body);
    const notes = evidenceNotes(f, ev, occ);
    if (notes.length === 1 && notes[0] === 'evidence_none') { // nothing at all: one message
      add(body, h('p', 'muted', t('evidence_none')));
      return;
    }
    add(body, groundingBlock(f, ev));
    for (const key of notes) add(body, h('p', 'muted fp-ground-none', t(key)));
    const proof = proofText(occ);
    if (proof) add(body, h('p', 'fp-proof', proof));
    const account = ev && ev.proof ? accountBlock(ev.proof, evidenceText(f.evidence)) : null;
    if (account) {
      add(body, account);
      return;
    }
    const text = evidenceText(f.evidence);
    if (!text) {
      if (!proof) add(body, h('p', 'muted', t('evidence_none')));
      return;
    }
    add(body, add(scrollBox('fp-evidence mono'), h('pre', null, text)));
  };
  paint(null);
  return { box, paint };
}

// The narrated attack scenario (exploit-narrative S3): read only, text nodes only, always labelled
// unverified. The server sends the closed view; nothing here runs or edits it.
export function attackCard(f) {
  const a = f.attack;
  if (!a || (a.status !== 'unverified' && a.status !== 'not_narrated')) return null;
  const box = section('attack_title', 'fp-attack');
  if (a.status !== 'unverified') {
    add(box, h('p', 'muted', t('attack_none', { reason: t('attack_reason_' + a.reason) })));
    return box;
  }
  const s = a.scenario;
  add(box, h('span', 'badge fp-attack-label', t('attack_label')));
  add(box, h('p', 'muted', t('attack_model', { model: a.model, driver: a.driver })));
  const pre = h('ul', 'fp-attack-pre');
  for (const p of s.preconditions) add(pre, h('li', null, p));
  add(box, h('h3', 'fp-sub', t('attack_pre')), pre);
  add(box, h('h3', 'fp-sub', t('attack_input')), h('p', null, s.attacker_input));
  add(box, h('h3', 'fp-sub', t('attack_payload')), add(scrollBox('fp-evidence mono'), h('pre', null, s.example_payload)));
  add(box, h('h3', 'fp-sub', t('attack_effect')), h('p', null, s.effect));
  add(box, h('h3', 'fp-sub', t('attack_fix')), h('p', null, s.fix));
  add(box, h('p', 'muted', t('attack_based', { path: a.based_on.path, start: a.based_on.start, end: a.based_on.end })));
  add(box, h('p', 'muted fp-hint', t('attack_note')));
  return box;
}

function codeCard(ctx, f) {
  if (!wantsCode(f)) return null; // nothing to show: no request, so no 422 in the console
  const box = section('sec_code');
  const body = h('div', 'fp-code-body');
  body.setAttribute('role', 'status');
  add(body, h('p', 'muted', t('code_loading')));
  add(box, body);
  const url = '/api/runs/' + encodeURIComponent(ctx.run.id) + '/findings/' + encodeURIComponent(f.id)
    + '/code?context=10&soft=1';
  ctx.api('GET', url).then((ex) => {
    clear(body);
    body.removeAttribute('role');
    const lookup = codeLookup(ex);
    if (lookup.show === 'message') { // the file cannot be shown: an answer, not an error
      add(body, h('p', 'muted', t(lookup.key)));
      return;
    }
    add(body, h('div', 'fp-code-path mono muted', ex.path));
    const code = scrollBox('fp-code');
    for (const line of excerptLines(ex, (f.location || {}).end_line)) {
      const row = h('div', 'code-line' + (line.hit ? ' hit' : ''));
      add(row, h('span', 'code-no', line.n), h('span', 'code-text', line.text));
      add(code, row);
    }
    add(body, code);
  }).catch((e) => {
    clear(body);
    body.removeAttribute('role');
    const why = codeFailure(e, 'code_none');
    add(body, h('p', 'muted', t(why.key, { reason: why.reason })));
  });
  return box;
}

function spans(parent, items) {
  for (const s of items) {
    const tag = { strong: 'strong', em: 'em', code: 'code' }[s.t];
    add(parent, tag ? h(tag, null, s.v) : document.createTextNode(s.v));
  }
}

function guideBlocks(blocks) {
  const wrap = h('div', 'fp-guide');
  for (const b of blocks) {
    if (b.t === 'p') {
      const p = h('p');
      spans(p, b.i);
      add(wrap, p);
    } else if (b.t === 'code') {
      add(wrap, add(scrollBox('fp-pre mono'), h('pre', null, b.v)));
    } else {
      const list = h(b.t === 'ol' ? 'ol' : 'ul');
      for (const item of b.items) {
        const li = h('li');
        spans(li, item);
        add(list, li);
      }
      add(wrap, list);
    }
  }
  return wrap;
}

// The button posts the existing fix-guide task for the run; its progress shows in the block.
function generator(ctx, host) {
  const wrap = h('div', 'fp-generate');
  const status = h('p', 'muted fp-progress');
  status.setAttribute('role', 'status');
  const go = button(t('fix_generate'), { icon: 'sparkle', cls: 'btn primary' });
  go.addEventListener('click', async () => {
    go.disabled = true;
    status.textContent = t('fix_generating');
    try {
      const task = await ctx.api('POST', '/api/runs/' + encodeURIComponent(ctx.run.id) + '/fix-guide',
        { lang: ctx.lang });
      const done = await ctx.follow(task.id, (name, data) => {
        const line = data.text || data.message || data.name;
        if (line) status.textContent = t('fix_generating') + ': ' + line;
      });
      await ctx.afterTask(done);
    } catch (e) {
      status.textContent = e.message;
      go.disabled = false;
    }
  });
  add(wrap, go, h('p', 'muted fp-hint', t('fix_guide_hint')), status);
  add(host, wrap);
}

function fixCard(ctx, found) {
  const box = section('sec_fix');
  const group = found && found.group;
  if (group && group.fix) add(box, h('p', 'fp-fix', group.fix.text));
  if (group && group.guide) {
    add(box, h('h3', 'fp-sub', t('fix_guide')), guideBlocks(group.guide));
    return box;
  }
  if (group && group.guide_error) add(box, h('p', 'muted', t('fix_no_guide', { reason: group.guide_error })));
  generator(ctx, box);
  return box;
}

// cve-enrichment S2: textContent only; an id is an anchor only when the model checked its URL.
function intelCard(f) {
  const block = intelBlock(f);
  if (!block) {
    if (!intelEmpty(f)) return null;
    const empty = section('sec_intel', 'fp-intel');
    add(empty, h('p', 'muted', t('intel_empty')));
    return empty;
  }
  const box = section('sec_intel', 'fp-intel');
  const list = h('dl', 'fp-facts');
  const row = (key, node) => add(list, h('dt', null, t(key)), node);
  row('intel_canonical', h('dd', 'mono', block.canonical));
  row('intel_status', h('dd', null, t('intel_status_' + block.status)));
  if (block.aliases.length) row('intel_aliases', h('dd', 'mono', block.aliases.join(', ')));
  for (const c of block.cvss) row('intel_cvss', h('dd', 'mono', c.text + ' ' + c.vector));
  row('intel_kev', h('dd', block.kev ? 'intel-kev' : null,
    block.kev ? t('intel_kev_listed', { day: block.kev.due || '-' }) : t('intel_kev_no')));
  if (block.epss) {
    row('intel_epss', h('dd', null, t('intel_epss_value', { score: block.epss.score, percentile: block.epss.percentile })));
  }
  for (const fix of block.fixed) row('intel_fixed', h('dd', 'mono', fix));
  row('intel_affected', h('dd', null, t('intel_affected_' + block.affected)));
  if (block.withdrawn) row('intel_withdrawn', h('dd', null, t('intel_withdrawn')));
  if (block.asOf) {
    row('intel_asof', h('dd', null, block.asOf + (block.age !== null ? ' (' + t('intel_age', { n: block.age }) + ')' : '')));
  }
  if (block.published) row('intel_published', h('dd', 'mono', block.published));
  if (block.modified) row('intel_modified', h('dd', 'mono', block.modified));
  if (block.sources.length) row('intel_sources', h('dd', 'mono', block.sources.join(', ')));
  for (const name of block.cweNames) row('intel_cwe', h('dd', null, name));
  if (block.sameAs.length) row('intel_same', h('dd', 'mono', block.sameAs.join(', ')));
  add(box, list);
  const links = h('div', 'fp-intel-links');
  add(links, h('span', 'fp-sub', t('intel_links')));
  const shown = new Set();
  for (const l of block.links) {
    if (shown.has(l.id)) continue; // one entry per id: the NVD page for a CVE
    shown.add(l.id);
    add(links, officialAnchor(l, 'fp-intel-link') || h('span', 'fp-intel-link mono', l.id));
  }
  add(box, links);
  if (block.summary) add(box, h('p', 'fp-sub', t('intel_summary')), h('p', 'muted', block.summary));
  add(box, h('p', 'muted fp-hint', t('intel_note')));
  return box;
}

function refsCard(f, group) {
  const box = section('sec_refs');
  const refs = referenceList(f, group);
  if (!refs.length) {
    add(box, h('p', 'muted', t('refs_none')));
    return box;
  }
  const list = h('dl', 'fp-facts');
  for (const [key, value] of refs) add(list, h('dt', null, t(key)), h('dd', 'mono', value));
  add(box, list);
  return box;
}

export function noteCard(ctx, f, occ) {
  const box = section('sec_notes');
  const saved = h('p', 'fp-note-saved');
  const sel = h('select');
  sel.setAttribute('aria-label', t('note_status'));
  const none = h('option', null, t('note_choose')); // nothing is chosen for the user
  none.value = '';
  add(sel, none);
  for (const v of ['accepted', 'false_positive']) {
    const opt = h('option', null, t('status_' + v));
    opt.value = v;
    add(sel, opt);
  }
  const text = h('textarea', 'fp-note-text');
  text.rows = 3;
  text.setAttribute('aria-label', t('note_text'));
  text.placeholder = t('note_placeholder');
  const msg = h('span', 'fp-note-msg muted');
  msg.setAttribute('role', 'status');
  const show = (note) => {
    saved.textContent = note ? t('note_label') + ': ' + t('status_' + note.status) + ' - ' + note.text
      : t('note_none');
    saved.classList.toggle('muted', !note);
    if (note) {
      sel.value = note.status;
      text.value = note.text;
    }
  };
  show(occ && occ.note);
  sel.value = occ && occ.note ? occ.note.status : '';
  const save = button(t('note_save'), { cls: 'btn primary small' });
  save.disabled = sel.value === '';
  sel.addEventListener('change', () => { save.disabled = sel.value === ''; });
  save.addEventListener('click', async () => {
    try {
      const note = await ctx.api('PUT', '/api/notes/' + encodeURIComponent(f.id),
        { status: sel.value, text: text.value });
      if (occ) occ.note = note;
      show(note);
      save.disabled = sel.value === '';
      msg.textContent = t('note_saved');
    } catch (e) {
      msg.textContent = e.message;
    }
  });
  add(box, saved, add(h('div', 'fp-note-form'), sel, text), add(h('div', 'fp-note-actions'), save, msg),
    h('p', 'muted fp-hint', t('note_gate')));
  return box;
}

// The suppression card: separate from the note, because it changes the gate. The label shows the
// mark the run recorded, or the entry just saved (it applies from the next scan).
function suppressCard(ctx, f, occ) {
  const box = section('sec_suppress', 'fp-suppress');
  const label = h('p', 'fp-sup-label');
  const reason = h('p', 'fp-sup-reason muted');
  const actions = h('div', 'fp-note-actions');
  const paint = () => {
    const mark = occ && occ.suppression;
    clear(actions);
    reason.textContent = '';
    label.className = 'fp-sup-label';
    if (!mark) {
      label.textContent = t('sup_none');
      label.classList.add('muted');
      add(actions, button(t('sup_open'), { cls: 'btn primary small', onClick: () => {
        openSuppressDialog(ctx, f, (saved) => {
          if (occ) occ.suppression = saved;
          paint();
        });
      } }));
      return;
    }
    if (isExpired(mark)) {
      label.textContent = t('sup_expired_tag');
      label.classList.add('sup-expired');
    } else {
      label.textContent = t('sup_label', { until: mark.until || t('sup_never'), owner: mark.owner || '-' });
      label.classList.add('sup-active');
    }
    reason.textContent = t('status_' + mark.status) + ' - ' + mark.reason;
    add(actions, button(t('sup_remove'), { cls: 'btn small', onClick: () => {
      openRemoveDialog(ctx, mark, () => {
        if (occ) occ.suppression = null;
        paint();
      });
    } }));
  };
  paint();
  add(box, label, reason, actions, h('p', 'muted fp-hint', t('sup_next_scan')));
  return box;
}

// The noise block of the finding (false-positive-reduction S3): why it was grouped as noise, with
// each reason, and the one click that marks it real (PUT) or takes the mark back (DELETE). Both
// are the user's click; the recorded signals never change, only the shown hint.
function applyNoise(target, next) {
  for (const key of Object.keys(target)) delete target[key];
  Object.assign(target, next);
}

function noiseCard(ctx, f, occ) {
  const n = occ && occ.noise;
  if (!n) return null;
  const box = card(null, 'fp-card fp-noise');
  const heading = h('h2', 'fp-heading');
  const body = h('div', 'fp-noise-body');
  const msg = h('p', 'fp-note-msg muted');
  msg.setAttribute('role', 'status');
  const url = '/api/noise/labels/' + encodeURIComponent(f.id) + '?run=' + encodeURIComponent(ctx.run.id);
  const send = async (method, payload) => {
    msg.textContent = t('noise_saving');
    try {
      const res = await ctx.api(method, url, payload);
      applyNoise(n, res.noise);
      msg.textContent = '';
      paint();
    } catch (e) {
      msg.textContent = t('noise_failed', { reason: e.message });
    }
  };
  function paint() {
    clear(body);
    const marked = !!(n.label && n.label.label === 'real');
    const grouped = n.hint === 'likely_noise';
    heading.textContent = marked ? t('noise_marked_real') : grouped ? t('noise_why') : t('noise_signals');
    box.dataset.hint = n.hint;
    add(body, h('span', 'badge noise-hint-badge hint-' + n.hint, t('noise_hint_' + n.hint)));
    const list = h('ul', 'fp-noise-reasons');
    for (const s of n.signals) {
      if (grouped || marked ? s.effect === 'noise' : true) {
        const way = signalDirection(s); // which way it pushes, in words, with its weight
        add(list, h('li', 'effect-' + s.effect, (s.text || s.reason) + ' (' + t('noise_sig_' + s.code) + ') - '
          + t(way.key, { weight: way.weight })));
      }
    }
    add(body, list);
    const tr = occ && occ.triage;
    if (tr) add(body, h('p', 'muted', t('model_verdict', { verdict: tr.verdict, model: tr.model || '' })));
    if (n.floor) add(body, h('p', 'muted', t('noise_floor', { floor: n.floor })));
    if (n.duplicate_of) add(body, h('p', 'muted', t('noise_dup', { id: n.duplicate_of })));
    const actions = h('div', 'fp-note-actions');
    if (marked) {
      add(actions, button(t('noise_undo'), { cls: 'btn small', onClick: () => send('DELETE') }));
    } else if (grouped) {
      add(actions, button(t('noise_mark_real'), { cls: 'btn primary small', onClick: () => send('PUT', { label: 'real' }) }));
    }
    add(body, actions, msg, h('p', 'muted fp-hint', t('noise_note')));
  }
  paint();
  add(box, heading, body);
  return box;
}

function occurrencesCard(ctx, detail) {
  const box = section('sec_occ');
  if (!detail.occurrences.length) {
    add(box, h('p', 'muted', t('occ_none')));
    return box;
  }
  const list = h('ul', 'items fp-occ');
  for (const o of detail.occurrences) {
    const li = h('li', 'item sev-' + o.severity);
    const link = h('button', 'item-link', o.title);
    link.type = 'button';
    link.dataset.id = o.id;
    link.addEventListener('click', () => ctx.go('finding', { id: o.id }));
    const where = h('span', 'item-where muted mono', o.where);
    where.title = o.where;
    add(li, h('i', 'dot'), h('span', 'sr-only', t('severity_' + o.severity)),
      add(h('span', 'item-text'), link, where));
    add(list, li);
  }
  add(box, list);
  return box;
}

export function historyCard(ctx, detail) {
  const box = section('sec_history');
  const rows = timelineRows(detail.history);
  if (rows.length < 2) {
    add(box, h('p', 'muted', t('history_none')));
    return box;
  }
  const list = h('ol', 'fp-timeline');
  for (const r of rows) {
    const li = h('li', 'fp-tl-row' + (r.present ? ' sev-' + r.severity : ' absent')
      + (r.run === detail.run ? ' current' : ''));
    add(li, h('i', 'fp-tl-dot'));
    const main = h('span', 'fp-tl-main');
    add(main, h('span', 'fp-tl-date', shortDate(r.date) || r.run));
    if (r.run === detail.run) add(main, h('span', 'pill', t('history_current')));
    const what = h('span', 'fp-tl-what');
    if (r.present) {
      add(what, h('span', 'fp-tl-sev', t('severity_' + r.severity)),
        h('span', 'state-chip state-' + r.state, stateLabel(r.state)));
      if (r.change) {
        const text = r.changedFrom
          ? t('severity_' + r.changedFrom) + ' → ' + t('severity_' + r.severity) : r.change;
        add(what, h('span', 'fp-tl-change', text));
      }
    } else {
      add(what, h('span', 'muted', t('history_absent')));
    }
    add(li, add(h('span', 'fp-tl-body'), main, what));
    if (r.run !== detail.run && r.present) {
      li.classList.add('openable');
      const open = h('button', 'fp-tl-open btn small', t('open_run'));
      open.type = 'button';
      open.addEventListener('click', () => ctx.go('finding', { id: detail.finding.id, run: r.run }));
      add(li, open);
    }
    add(list, li);
  }
  add(box, longTimeline(rows) ? add(scrollBox('fp-tl-scroll'), list) : list);
  return box;
}

function notFound(ctx, history) {
  const latest = ctx.runs[0];
  const action = latest && ctx.run && latest.id !== ctx.run.id
    ? button(t('open_latest'), { cls: 'btn primary', onClick: () => ctx.go('overview', { run: latest.id }) })
    : button(t('back_to_findings'), { cls: 'btn primary', onClick: () => ctx.back() });
  add(ctx.el, notice('info', t('nf_title'), t('nf_text', { id: ctx.id, run: ctx.run ? ctx.run.id : '' }), action));
  if (history && history.length) {
    const box = section('sec_history');
    add(box, h('p', 'muted', t('nf_elsewhere')));
    const list = h('ul', 'items');
    for (const r of history) {
      const li = h('li', 'item sev-' + r.severity);
      const link = h('button', 'item-link', shortDate(r.date) || r.run);
      link.type = 'button';
      link.addEventListener('click', () => ctx.go('finding', { id: ctx.id, run: r.run }));
      add(li, h('i', 'dot'), h('span', 'sr-only', t('severity_' + r.severity)),
        add(h('span', 'item-text'), link, h('span', 'item-where muted', t('severity_' + r.severity))));
      add(list, li);
    }
    add(box, list);
    add(ctx.el, box);
  }
}

function inField(target) {
  const tag = target && target.tagName ? target.tagName.toLowerCase() : '';
  return tag === 'input' || tag === 'textarea' || tag === 'select' || (target && target.isContentEditable === true);
}

// The proof of the finding from its own route; a failure leaves the page as it was, with a line.
// `query` is '' (bodies at 4 096 characters, the last 50 steps), 'full=1' (bodies to the recorded
// 64 KiB) or 'steps=all' (every step).
function loadEvidence(ctx, f, query, done) {
  const url = '/api/runs/' + encodeURIComponent(ctx.run.id) + '/findings/' + encodeURIComponent(f.id)
    + '/evidence' + (query ? '?' + query : '');
  const got = ctx.api('GET', url).then((res) => res.evidence).catch(() => null);
  if (done) got.then(done);
  return got;
}

function crumbs(ctx, f) {
  const nav = h('nav', 'fp-crumbs');
  nav.setAttribute('aria-label', t('fp_breadcrumb'));
  const back = h('button', 'link-btn', t('nav_findings'));
  back.type = 'button';
  back.addEventListener('click', () => ctx.back());
  const kind = h('button', 'link-btn', t('kind_' + f.kind));
  kind.type = 'button';
  kind.addEventListener('click', () => ctx.go('findings', { kind: f.kind }));
  add(nav, back, h('span', 'fp-crumb-sep', '/'), kind, h('span', 'fp-crumb-sep', '/'),
    h('span', 'fp-crumb-here mono', f.id));
  return nav;
}

function body(ctx, detail) {
  const f = detail.finding;
  const found = findGroup(ctx.data, f.id);
  const group = found && found.group;
  const occ = found && found.occ;
  const chip = { kind: 'finding', id: f.id, title: f.title, severity: f.severity, fkind: f.kind, code: wantsCode(f) };
  ctx.chip.attach(chip);
  ctx.onLeave(() => ctx.chip.drop(chip));
  const notes = noteCard(ctx, f, occ);
  const suppress = suppressCard(ctx, f, occ);
  const head = h('div', 'fp-head');
  const actions = h('div', 'fp-actions');
  add(actions, button(t('finding_ask'), { icon: 'sparkle', cls: 'btn primary', onClick: () => ctx.focusAssistant() }),
    button(t('sup_open'), { icon: 'shield', cls: 'btn', onClick: () => {
      const open = suppress.querySelector('.fp-note-actions button');
      if (open) open.click();
    } }),
    button(t('fp_add_note'), { icon: 'plus', cls: 'btn', onClick: () => {
      notes.scrollIntoView({ block: 'center' });
      const box = notes.querySelector('select');
      if (box) box.focus();
    } }));
  const copied = h('span', 'muted fp-copied');
  copied.setAttribute('role', 'status');
  add(actions, button(t('fp_copy_link'), { icon: 'copy', cls: 'btn', onClick: async () => {
    const ok = await copyText(String(window.location), window.navigator.clipboard);
    copied.textContent = ok ? t('copied') : t('copy_manual');
  } }), copied);
  add(head, crumbs(ctx, f), h('h1', 'view-title fp-title', f.title), badges(f, group), actions);
  add(ctx.el, head);

  const evidence = evidenceCard(f, occ);
  const proofSlot = h('div', 'fp-proof-slot');
  const exchanges = h('div', 'fp-pane');
  const how = h('div', 'fp-pane');
  const proof = h('div', 'fp-pane');
  const codeFix = h('div', 'fp-pane');
  const history = h('div', 'fp-pane');
  add(proof, proofSlot, evidence.box);
  add(codeFix, codeCard(ctx, f), fixCard(ctx, found), refsCard(f, group), intelCard(f), occurrencesCard(ctx, detail));
  add(how, attackCard(f));
  add(history, historyCard(ctx, detail));
  const tabs = createTabs([
    { id: 'proof', label: 'fp_tab_proof', panel: proof },
    { id: 'exchanges', label: 'fp_tab_exchanges', panel: exchanges },
    { id: 'found', label: 'fp_tab_found', panel: how },
    { id: 'code', label: 'fp_tab_code', panel: codeFix },
    { id: 'history', label: 'fp_tab_history', panel: history },
  ]);
  loadEvidence(ctx, f, '', (ev) => {
    evidence.paint(ev);
    clear(proofSlot);
    if (!ev && f.poc) add(proofSlot, h('p', 'muted', t('proof_load_failed')));
    // one request for every "Show all" of the page; each body repaints itself
    let fullAnswer = null;
    const showAll = () => {
      if (!fullAnswer) fullAnswer = loadEvidence(ctx, f, 'full=1').then((r) => { if (!r) fullAnswer = null; return r; });
      return fullAnswer;
    };
    const allSteps = () => loadEvidence(ctx, f, 'steps=all');
    const fetchStep = (n) => ctx.api('GET', '/api/runs/' + encodeURIComponent(ctx.run.id) + '/findings/'
      + encodeURIComponent(f.id) + '/code?context=5&soft=1&step=' + n);
    tool = (ev && ev.tool) || null;
    paintTeach(); // the tool's own solution and references arrive with the proof
    add(proofSlot, proofCard(ev, showAll), toolCard(ev, showAll));
    add(exchanges, exchangesCard(ev, showAll));
    add(codeFix, flowCard(ev, fetchStep));
    add(how, trajectoryCard(ev, allSteps));
    tabs.refresh();
  });
  const teach = h('div', 'td-slot');
  let tool = null;
  const paintTeach = () => {
    clear(teach);
    add(teach, teachingBlock(teachingSections({
      finding: f, group, occ, priority: detail.priority, fixes: ctx.fixes || null, tool,
    })));
  };
  paintTeach();
  const grid = h('div', 'fp-grid');
  add(grid, add(h('div', 'fp-col fp-main'), teach, tabs.el),
    add(h('div', 'fp-col fp-side'), descriptionCard(f), attackMapCard(f, detail.attack_map),
      noiseCard(ctx, f, occ), notes, suppress));
  add(ctx.el, grid);
}

// ctx: { el, id, run, runs, data, detail | null, missing: { history } | null, lang, api, follow,
// afterTask, go, back, chip, onLeave, focusAssistant, overlayOpen }
export function renderFindingPage(ctx) {
  if (!ctx.detail) {
    notFound(ctx, ctx.missing && ctx.missing.history);
    return;
  }
  const onKey = (ev) => {
    if (isBackKey(ev, inField(ev.target), ctx.overlayOpen())) {
      ev.preventDefault();
      ctx.back();
    }
  };
  document.addEventListener('keydown', onKey);
  ctx.onLeave(() => document.removeEventListener('keydown', onKey));
  body(ctx, ctx.detail);
}
