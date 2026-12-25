// The ATT&CK view (attack-map S2): the tactic matrix of one run from `GET /api/runs/{run}/attack`,
// tactics as columns in kill-chain order, techniques as rows with their finding counts. A
// technique opens the findings list filtered to its findings. Every text goes in with
// textContent. ctx: { el, go, data: { run, computed, tactics, unmapped, no_cwe } }
import { add, button, card, clear, h, notice } from './dom.js';
import { t } from './i18n.js';
import { viewHeader } from './overview.js';
import { tacticLabel, TECHNIQUE_ID } from './attackmap-model.js';

// The ids of the findings of one technique, from the matrix (a technique under several tactics
// lists the same ids each time).
export function findingIdsOf(data, technique) {
  const ids = new Set();
  for (const tactic of (data && data.tactics) || []) {
    for (const item of tactic.techniques || []) {
      if (item.id === technique) for (const id of item.finding_ids || []) ids.add(String(id));
    }
  }
  return ids;
}

export function renderAttackMap(ctx) {
  clear(ctx.el);
  const data = ctx.data || {};
  const tactics = (data.tactics || []).filter((x) => x && Array.isArray(x.techniques));
  add(ctx.el, viewHeader(t('attackview_title'), t('attackview_hint')));
  if (!tactics.length) {
    add(ctx.el, notice('info', t('attackview_empty'), '', null));
    return;
  }
  const grid = h('div', 'attack-matrix');
  for (const tactic of tactics) {
    const col = h('section', 'attack-col');
    add(col, h('h2', 'attack-tactic', tacticLabel(tactic.tactic, t)));
    for (const item of tactic.techniques) {
      if (!TECHNIQUE_ID.test(String(item.id))) continue;
      const row = button(String(item.id) + ' ' + String(item.name), {
        cls: 'attack-tech',
        title: false,
        onClick: () => ctx.go('findings', { technique: String(item.id) }),
      });
      add(row, h('span', 'attack-count', String(item.count)));
      add(col, row);
    }
    add(grid, col);
  }
  const box = card(null, 'attack-card');
  add(box, grid);
  add(box, h('p', 'muted', t('attackview_totals', { unmapped: data.unmapped || 0, nocwe: data.no_cwe || 0 })));
  if (data.unmapped) add(box, h('p', 'muted', t('attackview_unmapped_hint', { n: data.unmapped })));
  add(ctx.el, box);
}
