// attack-map: the ATT&CK techniques of a finding as the page and the matrix show them. Pure (no DOM).
// The payload carries the closed view (assay.attackmap.view); an id is checked again here and the
// technique page URL is rebuilt from it, so a link is never a stored string. The anchor itself is
// made only by official-link.js (attack.mitre.org, path /techniques/).

export const TECHNIQUE_ID = /^T\d{4}(\.\d{3})?$/;

// T1190 -> attack.mitre.org/techniques/T1190/ ; T1059.007 -> attack.mitre.org/techniques/T1059/007/
export function techniqueUrl(id) {
  if (!TECHNIQUE_ID.test(String(id))) return null;
  return ['https:', '', 'attack.mitre.org', 'techniques', ...String(id).split('.'), ''].join('/');
}

export function techniqueLink(id) {
  const url = techniqueUrl(id);
  return url ? { kind: 'attack', id: String(id), url } : null;
}

// Tactic short name to its words when the page has no table entry: `lateral-movement` -> `Lateral movement`.
export function tacticLabel(short, t) {
  const key = 'attack_tactic_' + String(short).replace(/-/g, '_');
  const known = t(key);
  if (known && known !== key) return known;
  const words = String(short).replace(/-/g, ' ');
  return words.charAt(0).toUpperCase() + words.slice(1);
}

// [] for a finding with none; each entry { id, name, tactics, capec, link }.
export function attackTechniques(finding) {
  const raw = finding && finding.attack_techniques;
  if (!Array.isArray(raw)) return [];
  const out = [];
  for (const item of raw) {
    if (!item || typeof item !== 'object' || !TECHNIQUE_ID.test(String(item.id))) continue;
    out.push({
      id: String(item.id),
      name: String(item.name || ''),
      tactics: (Array.isArray(item.tactics) ? item.tactics : []).map(String),
      capec: (Array.isArray(item.capec) ? item.capec : []).map(String).filter((c) => /^CAPEC-\d+$/.test(c)),
      link: techniqueLink(item.id),
    });
  }
  return out;
}
