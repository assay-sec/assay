// The pure rules of the Alerts view (alert-panel S4): the counters, the filters, the empty states,
// the "who is hit" list of one alert, the answer of "Am I affected?" and the keyboard move between
// rows. No DOM access, so Node proves them (tests/js/alerts.test.mjs). The ranking itself is the
// server's (criterion 25): the rows come in the order `GET /api/alerts` sent and are never re-sorted.

export const STATE_FILTERS = ['open', 'new', 'seen', 'dismissed', 'resolved', 'all'];
export const TYPES = ['malware', 'kev', 'advisory', 'eol', 'epss', 'action'];
export const UPDATE_COMMAND = 'assay alerts update';
const DAY_MS = 86400000;
const ID_FORMS = {
  CVE: /^CVE-\d{4}-\d{4,19}$/i,
  GHSA: /^GHSA(-[2-9cfghjmpqrvwx]{4}){3}$/i,
  MAL: /^MAL-\d{4}-\d{1,12}$/i,
};
const OTHER_ID = /^[A-Za-z][A-Za-z0-9]{1,15}-[A-Za-z0-9._:-]{1,80}$/;

// The five counters of criterion 32, in order. `projects` is the number of registered projects.
export function counterCards(payload) {
  const c = (payload && payload.counters) || {};
  return [
    { id: 'new', n: c.new || 0 },
    { id: 'malware', n: c.malware || 0 },
    { id: 'kev', n: c.kev || 0 },
    { id: 'epss', n: c.epss || 0 },
    { id: 'projects', n: (payload && payload.projects) || 0 },
  ];
}

// Whole days between an ISO date or instant and `now` (a Date); null when it does not parse.
export function ageDays(value, now) {
  const when = Date.parse(String(value || ''));
  if (Number.isNaN(when)) return null;
  return Math.max(0, Math.floor((now.getTime() - when) / DAY_MS));
}

// The text key and fields of "last update ..." from the payload's `last_update` ({at, sources}, `at` a
// UTC ISO time) or, in the older shape, a plain date. Minutes, hours or days since `now`; `never`
// when no update ever finished. A clock a little ahead of the server never shows a negative age.
export function updateAge(lastUpdate, now) {
  if (typeof lastUpdate === 'string') {
    const days = ageDays(lastUpdate, now);
    if (days === null) return { key: 'al_update_never', values: {} };
    return days === 0 ? { key: 'al_update_today', values: {} } : { key: 'al_update_days', values: { n: days } };
  }
  const when = Date.parse(String((lastUpdate && lastUpdate.at) || ''));
  if (Number.isNaN(when)) return { key: 'al_update_never', values: {} };
  const minutes = Math.max(0, Math.floor((now.getTime() - when) / 60000));
  if (minutes < 1) return { key: 'al_update_now', values: {} };
  if (minutes < 60) return { key: 'al_update_minutes', values: { n: minutes } };
  if (minutes < 1440) return { key: 'al_update_hours', values: { n: Math.floor(minutes / 60) } };
  return { key: 'al_update_days', values: { n: Math.floor(minutes / 1440) } };
}

// The rows of the "Sources" strip: one per source of `last_update.sources`, sorted by id. The error
// is outside text: the view only ever puts it in with textContent.
export function sourceRows(lastUpdate, now) {
  const map = lastUpdate && lastUpdate.sources;
  if (!map || typeof map !== 'object' || Array.isArray(map)) return [];
  return Object.keys(map).sort().map((id) => {
    const r = map[id] || {};
    return {
      id, ok: r.ok === true, items: Number.isInteger(r.items) ? r.items : 0,
      error: typeof r.error === 'string' ? r.error : '', age: updateAge({ at: r.at }, now),
    };
  });
}

const LINK_KEYS = { nvd: 'al_link_nvd', cve: 'al_link_cve', ghsa: 'al_link_ghsa', osv: 'al_link_osv', endoflife: 'al_link_endoflife', cwe: 'al_link_cwe' };

// The visible name of a link (the site, not the id) and the id for its accessible label.
export function linkLabel(link) {
  return { key: LINK_KEYS[link && link.kind] || 'al_link_other', id: String((link && link.id) || '') };
}

// The end-of-life facts of an `eol` alert, or null: `past` says whether the date is behind us.
export function eolFacts(alert) {
  const e = alert && alert.eol;
  if (!e || typeof e !== 'object') return null;
  const left = Number.isInteger(e.days_left) ? e.days_left : null;
  return { product: String(e.product || ''), cycle: String(e.cycle || ''), date: String(e.eol_date || ''), past: left !== null && left < 0, days: left === null ? null : Math.abs(left) };
}

// The text key of a type chip, or null for a type this page does not know (shown as a generic chip).
export function typeLabelKey(type) {
  return TYPES.includes(type) ? 'al_type_' + type : null;
}

// What the "Advisory" column and the detail heading show: the advisory id, or product and cycle for
// an end-of-life alert, so that column is never blank.
export function idText(alert) {
  const end = eolFacts(alert);
  if (end) return (end.product + ' ' + end.cycle).trim();
  return alert.advisory || alert.name || '';
}

// The age of one alert in the table ("today", "3 days").
export function alertAge(alert, now) {
  const days = ageDays(alert && (alert.modified || alert.created), now);
  if (days === null) return { key: 'al_age_unknown', values: {} };
  if (days === 0) return { key: 'al_age_today', values: {} };
  return { key: 'al_age_days', values: { n: days } };
}

// Which empty state, if any: no registered project (the user has to scan first), or no alert for
// the current filter. `none` when there is something to show.
export function emptyKind(payload, filters) {
  if (!payload || !Array.isArray(payload.alerts)) return 'none';
  if (payload.alerts.length) return 'none';
  if (!payload.projects) return 'no_projects';
  const narrowed = filters && (filters.state !== 'open' || filters.project || filters.type);
  return narrowed ? 'no_match' : 'no_alerts';
}

// The query string of `GET /api/alerts` for the filters; values outside the closed lists are dropped.
export function listQuery(filters) {
  const parts = [];
  const f = filters || {};
  if (f.state && f.state !== 'open' && STATE_FILTERS.includes(f.state)) parts.push('state=' + encodeURIComponent(f.state));
  if (f.type && TYPES.includes(f.type)) parts.push('type=' + encodeURIComponent(f.type));
  if (f.project && /^[A-Za-z0-9._-]{1,60}-[0-9a-f]{12}$/.test(f.project)) parts.push('project=' + encodeURIComponent(f.project));
  return parts.length ? '?' + parts.join('&') : '';
}

// The projects of the loaded rows for the project filter: [{ key, label }] without duplicates.
export function projectOptions(alerts, extra) {
  const seen = new Map();
  for (const a of (alerts || [])) if (!seen.has(a.project)) seen.set(a.project, a.label || a.project);
  if (extra && extra.key && !seen.has(extra.key)) seen.set(extra.key, extra.label || extra.key);
  return Array.from(seen, ([key, label]) => ({ key, label })).sort((a, b) => a.label.localeCompare(b.label));
}

// "Who is hit" for the selected alert: every loaded alert with the same advisory, package and
// version (the same advisory in several projects), the selected one first.
export function whoIsHit(alerts, selected) {
  if (!selected) return [];
  const same = (alerts || []).filter((a) => a.advisory === selected.advisory && a.ecosystem === selected.ecosystem
    && a.name === selected.name && a.version === selected.version);
  const rest = same.filter((a) => a.id !== selected.id);
  return [selected].concat(rest).map((a) => ({
    id: a.id, project: a.project, label: a.label, scope: a.scope, direct: a.direct, state: a.state,
  }));
}

// "direct" / "transitive" / unknown, as a text key.
export function directKey(direct) {
  if (direct === true) return 'al_direct';
  if (direct === false) return 'al_transitive';
  return 'al_direct_unknown';
}

// The text key of "what happened" for an alert type.
export function happenedKey(alert) {
  return 'al_what_' + (TYPES.includes(alert && alert.type) ? alert.type : 'other');
}

// Does opening this alert move it from new to seen? Only a `new` one.
export function needsSeen(alert) {
  return Boolean(alert) && alert.state === 'new';
}

// The counters after an alert moved from `from` to `to` (open states: new, seen), so the strip
// follows a click without another request.
export function applyMove(payload, alert, to) {
  const counters = Object.assign({}, payload.counters);
  if (alert.state === 'new' && to !== 'new') counters.new = Math.max(0, (counters.new || 0) - 1);
  if (to === 'dismissed' && (alert.state === 'new' || alert.state === 'seen')) {
    counters.open = Math.max(0, (counters.open || 0) - 1);
    if (TYPES.includes(alert.type)) counters[alert.type] = Math.max(0, (counters[alert.type] || 0) - 1);
  }
  return Object.assign({}, payload, { counters });
}

// Is `text` shaped like an advisory id the server accepts? The server decides; this only saves a
// round trip for an empty or obviously wrong box.
export function plausibleId(text) {
  const value = String(text || '').trim();
  if (!value || value.length > 120) return false;
  const form = ID_FORMS[value.split('-')[0].toUpperCase()];
  return form ? form.test(value) : OTHER_ID.test(value);
}

// The answer of `GET /api/alerts/affected` as the view shows it (criteria 29 to 31 and 35). An
// answer the cache could not give is never "0 projects" (criterion 30).
export function affectedAnswer(result) {
  if (!result || result.answered !== true) {
    return { kind: 'unanswered', id: result && result.advisory ? result.advisory : '', rows: [] };
  }
  const rows = Array.isArray(result.affected) ? result.affected : [];
  if (!rows.length) {
    return { kind: 'none', id: result.advisory, total: result.projects_total || 0, rows: [] };
  }
  return {
    kind: 'some', id: result.advisory, total: result.projects_total || 0, count: result.projects_affected || 0, rows,
  };
}

// The next row index for a key: arrows, Home and End stay inside the list; null for another key.
export function nextRow(count, current, key) {
  if (!count) return null;
  const at = current === null || current === undefined || current < 0 ? -1 : current;
  if (key === 'ArrowDown' || key === 'j') return Math.min(count - 1, at + 1);
  if (key === 'ArrowUp' || key === 'k') return Math.max(0, at <= 0 ? 0 : at - 1);
  if (key === 'Home') return 0;
  if (key === 'End') return count - 1;
  return null;
}

// How many rows a response left out (the 500 cap), as a number the view can print.
export function moreCount(payload) {
  return payload && Number.isInteger(payload.more) && payload.more > 0 ? payload.more : 0;
}

// The `epss` block as "0.08 -> 0.61"; '' when it holds no numbers.
export function epssText(epss) {
  if (!epss || typeof epss !== 'object') return '';
  const fmt = (x) => (typeof x === 'number' ? x.toFixed(2) : null);
  const before = fmt(epss.prev);
  const now = fmt(epss.now);
  if (now === null) return '';
  return before === null ? now : before + ' -> ' + now;
}
