// suppressions S4 (checks C45, C46, C48, C49): the pure rules of the suppression form and labels,
// proved in Node. Values come from the plan's criteria.
import test from 'node:test';
import assert from 'node:assert/strict';

import {
  defaultUntil, expiringSoon, formBody, isExpired, isSuppressed, markFromEntry, STATUSES,
} from '../../src/assay/web/static/suppress-model.js';

const NOW = new Date('2026-11-20T23:30:00Z');

test('the form pre-fills today plus 90 days for accepted and nothing for a false positive', () => {
  assert.equal(defaultUntil('accepted', NOW), '2027-02-18');
  assert.equal(defaultUntil('false_positive', NOW), '');
  assert.deepEqual(STATUSES, ['accepted', 'false_positive']);
});

test('the body keeps what the user typed and turns empty fields into null', () => {
  assert.deepEqual(
    formBody('abc', { status: 'accepted', reason: '  my reason ', until: '', owner: ' ' }),
    { finding: 'abc', status: 'accepted', reason: '  my reason ', until: null, owner: null },
  );
  assert.deepEqual(
    formBody('abc', { status: 'false_positive', reason: 'r', until: '2027-01-01', owner: 'ana' }),
    { finding: 'abc', status: 'false_positive', reason: 'r', until: '2027-01-01', owner: 'ana' },
  );
});

test('active and expiring leave the gate, expired does not', () => {
  assert.equal(isSuppressed({ state: 'active' }), true);
  assert.equal(isSuppressed({ state: 'expiring' }), true);
  assert.equal(isSuppressed({ state: 'expired' }), false);
  assert.equal(isSuppressed(null), false);
  assert.equal(isExpired({ state: 'expired' }), true);
  assert.equal(isExpired({ state: 'active' }), false);
});

test('a saved entry becomes the mark of the page', () => {
  const entry = { id: 'sup-1', status: 'accepted', reason: 'why', owner: 'ana', until: '2027-02-18', state: 'active', via: 'web' };
  assert.deepEqual(markFromEntry(entry), {
    id: 'sup-1', status: 'accepted', reason: 'why', owner: 'ana', until: '2027-02-18', state: 'active',
  });
});

test('the expiring soon list has at most 5 items, earliest first, and only expiring ones', () => {
  const items = [
    ...Array.from({ length: 7 }, (_, i) => ({ id: 'f' + i, state: 'expiring', until: '2026-12-0' + (9 - i) })),
    { id: 'x', state: 'active', until: '2026-11-21' },
    { id: 'y', state: 'expired', until: '2026-11-01' },
  ];
  const soon = expiringSoon({ items });
  assert.equal(soon.length, 5);
  assert.deepEqual(soon.map((i) => i.until), ['2026-12-03', '2026-12-04', '2026-12-05', '2026-12-06', '2026-12-07']);
  assert.deepEqual(expiringSoon(null), []);
  assert.deepEqual(expiringSoon({}), []);
});
