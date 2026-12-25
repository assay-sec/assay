// Pure rules of the suppression form and labels (suppressions S4). No DOM access: Node proves them
// (tests/js/suppress.test.mjs). The views put every text into the page with textContent.

export const DEFAULT_DAYS = 90;
export const SOON_LIMIT = 5;
export const STATUSES = ['accepted', 'false_positive'];

// "YYYY-MM-DD" of `now` (UTC) plus `days`.
export function dayAfter(now, days) {
  const d = new Date(now.getTime() + days * 86400000);
  return d.toISOString().slice(0, 10);
}

// The date the form pre-fills: today + 90 days for `accepted`, empty (no expiry) otherwise.
export function defaultUntil(status, now = new Date()) {
  return status === 'accepted' ? dayAfter(now, DEFAULT_DAYS) : '';
}

// The body of PUT /api/suppressions for one finding. Empty fields become null so the server
// applies its own defaults and refuses what it must.
export function formBody(findingId, form) {
  const until = (form.until || '').trim();
  const owner = (form.owner || '').trim();
  return {
    finding: findingId,
    status: form.status,
    reason: form.reason,
    until: until === '' ? null : until,
    owner: owner === '' ? null : owner,
  };
}

// Is this finding out of the gate now: an active or expiring suppression (an expired one counts).
export function isSuppressed(mark) {
  return !!mark && (mark.state === 'active' || mark.state === 'expiring');
}

export function isExpired(mark) {
  return !!mark && mark.state === 'expired';
}

// The mark the page shows after the server answered a PUT: the entry, as a finding mark.
export function markFromEntry(entry) {
  return {
    id: entry.id, status: entry.status, reason: entry.reason, owner: entry.owner || '',
    until: entry.until, state: entry.state,
  };
}

// Up to `limit` findings of the overview whose suppression ends soon, earliest first.
export function expiringSoon(suppressed, limit = SOON_LIMIT) {
  if (!suppressed || !Array.isArray(suppressed.items)) return [];
  return suppressed.items
    .filter((i) => i.state === 'expiring')
    .sort((a, b) => String(a.until).localeCompare(String(b.until)) || a.id.localeCompare(b.id))
    .slice(0, limit);
}
