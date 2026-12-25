// attack-map S1: the "ATT&CK" card of the finding page. Every text goes in with textContent; a
// technique id is an anchor only through official-link.js (attack.mitre.org, /techniques/).
import { add, card, h } from './dom.js';
import { t } from './i18n.js';
import { officialAnchor } from './official-link.js';
import { attackTechniques, tacticLabel } from './attackmap-model.js';

// `note` is the detail's `attack_map`: why an installed map links nothing to this finding.
function noteCard(note) {
  let text = null;
  if (note && note.state === 'no_cwe') text = t('attackmap_no_cwe');
  else if (note && note.state === 'none_linked' && Array.isArray(note.cwe) && note.cwe.length) {
    text = t('attackmap_none_linked', { cwe: note.cwe.map(String).join(', ') });
  }
  if (!text) return null;
  const box = card(null, 'fp-card fp-attackmap');
  add(box, h('h2', 'fp-heading', t('sec_attackmap')), h('p', 'muted', text));
  return box;
}

export function attackMapCard(f, note) {
  const items = attackTechniques(f);
  if (!items.length) return noteCard(note);
  const box = card(null, 'fp-card fp-attackmap');
  add(box, h('h2', 'fp-heading', t('sec_attackmap')));
  const list = h('ul', 'fp-attack-list');
  for (const item of items) {
    const li = h('li', 'fp-attack-item');
    add(li, officialAnchor(item.link, 'fp-intel-link') || h('span', 'mono', item.id), h('span', null, ' ' + item.name));
    const tactics = item.tactics.map((x) => tacticLabel(x, t)).join(', ');
    if (tactics) add(li, h('span', 'muted', ' · ' + tactics));
    if (item.capec.length) add(li, h('span', 'muted mono', ' · ' + t('attackmap_via', { capec: item.capec.join(', ') })));
    add(list, li);
  }
  add(box, list, h('p', 'muted fp-hint', t('attackmap_note')));
  return box;
}
