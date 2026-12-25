// The one place a static script writes a link (AD-124). Every other script keeps the rule "no href,
// src or srcdoc assignment" (tests/test_wux_s2.py and others scan them). A link is made only from
// a validated cve-enrichment link: https on one of the five official hosts, and the URL itself was
// rebuilt from a validated id by the server (assay.intel.view). Anything else is not an anchor.
import { isOfficialUrl } from './finding-model.js';

// The one extra host: endoflife.date, only for an `eol` alert's link, only its `/<slug>` page
// with the slug the server took from its closed product list (the id repeats it).
const EOL_SLUG = /^[a-z0-9][a-z0-9.-]{0,40}$/;

export function isEndOfLifeLink(link) {
  if (!link || link.kind !== 'endoflife' || !EOL_SLUG.test(String(link.id))) return false;
  try {
    const u = new URL(link.url);
    return u.protocol === 'https:' && u.hostname === 'endoflife.date' && u.username === '' && u.password === '' &&
      u.port === '' && u.search === '' && u.hash === '' && u.pathname === '/' + link.id;
  } catch (e) {
    return false;
  }
}

export function officialAnchor(link, cls) {
  if (!link || !(isOfficialUrl(link.url) || isEndOfLifeLink(link))) return null;
  const a = document.createElement('a'); // ALLOWED_ANCHOR
  if (cls) a.className = cls;
  a.textContent = String(link.id);
  a.href = link.url; // ALLOWED_HREF_WRITE
  a.setAttribute('rel', 'noopener noreferrer');
  a.setAttribute('target', '_blank');
  return a;
}
