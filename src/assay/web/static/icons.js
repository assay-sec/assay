// Inline SVG icons (web-redesign S1, criterion 19). Each is built with createElementNS from a closed
// list of element names, with stroke="currentColor" so it follows the text colour; no icon font,
// no image file, no request. Attribute values are fixed here (nothing from the page's data), and
// any text of a label goes through textContent in the caller.

// Most paths are from Lucide (ISC), some of those from Feather (MIT): see THIRD_PARTY_LICENSES.md.

const NS = 'http://www.w3.org/2000/svg';

const P = (d) => ['path', { d }];
const C = (cx, cy, r) => ['circle', { cx, cy, r }];
const R = (x, y, width, height, rx) => ['rect', { x, y, width, height, rx: rx || 1 }];

// 24 x 24 drawing box, 2 px stroke, round caps.
export const ICONS = {
  overview: [R(3, 3, 7, 9), R(14, 3, 7, 5), R(14, 12, 7, 9), R(3, 16, 7, 5)],
  findings: [P('M8 6h13'), P('M8 12h13'), P('M8 18h13'), P('M3 6h.01'), P('M3 12h.01'), P('M3 18h.01')],
  code: [P('m16 18 6-6-6-6'), P('m8 6-6 6 6 6')],
  key: [C(7.5, 15.5, 5.5), P('m21 2-9.6 9.6'), P('m15.5 7.5 3 3L22 7l-3-3')],
  package: [
    P('m16.5 9.4-9-5.19'),
    P('M21 8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16Z'),
    P('m3.3 7 8.7 5 8.7-5'), P('M12 22V12'),
  ],
  link: [
    P('M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71'),
    P('M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71'),
  ],
  container: [P('M21 8.5 12 3 3 8.5v7L12 21l9-5.5Z'), P('m3 8.5 9 5.5 9-5.5'), P('M12 14v7')],
  globe: [
    C(12, 12, 10), P('M2 12h20'),
    P('M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z'),
  ],
  runs: [C(12, 12, 9), P('M12 7v5l3 2')],
  history: [P('M3 12a9 9 0 1 0 3-6.7L3 8'), P('M3 3v5h5'), P('M12 7v5l3 2')],
  search: [C(11, 11, 7), P('m21 21-4.3-4.3')],
  sun: [
    C(12, 12, 4), P('M12 2v2'), P('M12 20v2'), P('m4.93 4.93 1.41 1.41'), P('m17.66 17.66 1.41 1.41'),
    P('M2 12h2'), P('M20 12h2'), P('m6.34 17.66-1.41 1.41'), P('m19.07 4.93-1.41 1.41'),
  ],
  moon: [P('M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z')],
  chat: [P('M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z')],
  menu: [P('M4 6h16'), P('M4 12h16'), P('M4 18h16')],
  check: [P('M20 6 9 17l-5-5')],
  alert: [P('m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3z'), P('M12 9v4'), P('M12 17h.01')],
  // extras the views use (not part of the 16 of the criterion)
  'arrow-up': [P('M12 19V5'), P('m5 12 7-7 7 7')],
  'arrow-down': [P('M12 5v14'), P('m19 12-7 7-7-7')],
  x: [P('M18 6 6 18'), P('m6 6 12 12')],
  minus: [P('M5 12h14')],
  'chevron-left': [P('m15 18-6-6 6-6')],
  'chevron-right': [P('m9 18 6-6-6-6')],
  plus: [P('M12 5v14'), P('M5 12h14')],
  // a four-point spark (generate), a ticked list (triage) and an open book (guides)
  sparkle: [
    P('M12 3l1.9 5.6L19.5 10.5l-5.6 1.9L12 18l-1.9-5.6L4.5 10.5l5.6-1.9Z'), P('M19 3v4'), P('M21 5h-4'),
  ],
  checklist: [P('m3 6 1.5 1.5L7 5'), P('m3 12 1.5 1.5L7 11'), P('m3 18 1.5 1.5L7 17'), P('M11 6h10'), P('M11 12h10'), P('M11 18h10')],
  // log viewer: a terminal, a pulse, wrap, copy, download, pause and play
  terminal: [P('m4 17 6-6-6-6'), P('M12 19h8')],
  activity: [P('M22 12h-4l-3 9L9 3l-3 9H2')],
  wrap: [P('M3 6h18'), P('M3 12h15a3 3 0 1 1 0 6h-4'), P('m16 16-2 2 2 2'), P('M3 18h7')],
  json: [
    P('M8 3H7a2 2 0 0 0-2 2v5a2 2 0 0 1-2 2 2 2 0 0 1 2 2v5a2 2 0 0 0 2 2h1'),
    P('M16 21h1a2 2 0 0 0 2-2v-5c0-1.1.9-2 2-2a2 2 0 0 1-2-2V5a2 2 0 0 0-2-2h-1'),
  ],
  copy: [R(9, 9, 13, 13, 2), P('M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1')],
  download: [P('M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4'), P('m7 10 5 5 5-5'), P('M12 15V3')],
  pause: [R(6, 4, 4, 16, 1), R(14, 4, 4, 16, 1)],
  play: [P('m6 3 14 9-14 9Z')],
  bell: [P('M6 8a6 6 0 0 1 12 0c0 7 3 9 3 9H3s3-2 3-9'), P('M10.3 21a1.94 1.94 0 0 0 3.4 0')],
  refresh: [P('M21 12a9 9 0 1 1-3-6.7L21 8'), P('M21 3v5h-5')],
  shield: [P('M12 2 20.5 6v6.2c0 4.5-3.4 8.2-8.5 9.8-5.1-1.6-8.5-5.3-8.5-9.8V6z')],
  upload: [P('M12 19V5'), P('m5 12 7-7 7 7')],
  crosshair: [C(12, 12, 8), P('M12 2v4'), P('M12 18v4'), P('M2 12h4'), P('M18 12h4')],
  book: [P('M4 19.5A2.5 2.5 0 0 1 6.5 17H20'), P('M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2Z')],
};

export const REQUIRED = [
  'overview', 'findings', 'code', 'key', 'package', 'link', 'container', 'globe', 'runs', 'search',
  'sun', 'moon', 'chat', 'menu', 'check', 'alert',
];

function make(doc, name, attrs) {
  const el = doc.createElementNS(NS, name);
  for (const key of Object.keys(attrs)) el.setAttribute(key, String(attrs[key]));
  return el;
}

// An icon of `size` px, or null for a name that is not in the list. A decorative icon (the
// default) is hidden from assistive technology; the button that holds it carries the name.
export function icon(name, options = {}, doc = document) {
  const parts = Object.prototype.hasOwnProperty.call(ICONS, name) ? ICONS[name] : null;
  if (!parts) return null;
  const size = options.size || 16;
  const svg = make(doc, 'svg', {
    viewBox: '0 0 24 24', width: size, height: size, fill: 'none', stroke: 'currentColor',
    'stroke-width': 2, 'stroke-linecap': 'round', 'stroke-linejoin': 'round', class: 'icon icon-' + name,
  });
  if (options.decorative !== false) svg.setAttribute('aria-hidden', 'true');
  for (const [tag, attrs] of parts) svg.appendChild(make(doc, tag, attrs));
  return svg;
}

// The product mark: a faceted shield, filled by the accent token through CSS classes.
export function mark(size = 22, doc = document) {
  const svg = make(doc, 'svg', {
    viewBox: '0 0 24 24', width: size, height: size, class: 'mark', 'aria-hidden': 'true',
  });
  svg.appendChild(make(doc, 'path', {
    class: 'mark-body', d: 'M12 2 20.5 6v6.2c0 4.5-3.4 8.2-8.5 9.8-5.1-1.6-8.5-5.3-8.5-9.8V6z',
  }));
  svg.appendChild(make(doc, 'path', {
    class: 'mark-facet', d: 'M12 2v19.9c5.1-1.6 8.5-5.3 8.5-9.7V6z',
  }));
  svg.appendChild(make(doc, 'path', {
    class: 'mark-tick', d: 'm8.3 12.2 2.6 2.6 4.9-5.3',
  }));
  return svg;
}
