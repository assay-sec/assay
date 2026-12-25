// web-ux S2 (checks C13, C21, C19): the pure formatting of the assistant column, proved in Node.
import test from 'node:test';
import assert from 'node:assert/strict';

import { conversationLabel, formatMeter, StreamBuffer } from '../../src/assay/web/static/format.js';
import { setStrings, t } from '../../src/assay/web/static/i18n.js';

// the tables the server sends (assay.web.i18n), reduced to the keys these tests use
const EN = {
  meter_unknown_cost: 'cost: unknown',
  meter_cost_of: '{cost} of {max}',
  meter_steps: '{n} of {max} steps',
  meter_minutes: '{n} of {max} min',
  chat_fallback_title: 'conversation {id}',
};
const PT = {
  meter_unknown_cost: 'custo: desconhecido',
  meter_cost_of: '{cost} de {max}',
  meter_steps: '{n} de {max} passos',
  meter_minutes: '{n} de {max} min',
  chat_fallback_title: 'conversa {id}',
};
setStrings(EN);

test('meter shows cost, steps and minutes against the ceilings', () => {
  const m = formatMeter({
    cost_usd: 0.42, max_usd: 2, steps: 7, max_steps: 20, minutes: 3.2, max_minutes: 15,
  });
  assert.equal(m.cost, '$0.42 of $2.00');
  assert.equal(m.steps, '7 of 20 steps');
  assert.equal(m.minutes, '3 of 15 min');
  setStrings(PT);
  const pt = formatMeter({
    cost_usd: 0.42, max_usd: 2, steps: 7, max_steps: 20, minutes: 3.2, max_minutes: 15,
  });
  assert.equal(pt.cost, '$0.42 de $2.00');
  assert.equal(pt.steps, '7 de 20 passos');
  assert.equal(pt.minutes, '3 de 15 min');
  setStrings(EN);
});

test('t fills fields and echoes an unknown key', () => {
  assert.equal(t('meter_steps', { n: 1, max: 2 }), '1 of 2 steps');
  assert.equal(t('no_such_key'), 'no_such_key');
});

test('meter shows the unknown cost when the driver reports no cost', () => {
  const m = formatMeter({
    cost_usd: null, max_usd: 2, steps: 0, max_steps: 20, minutes: 0, max_minutes: 15,
  });
  assert.equal(m.cost, 'cost: unknown');
  assert.equal(m.minutes, '0 of 15 min');
  setStrings(PT);
  assert.equal(formatMeter({
    cost_usd: null, max_usd: 2, steps: 0, max_steps: 20, minutes: 0, max_minutes: 15,
  }).cost, 'custo: desconhecido');
  setStrings(EN);
});

test('stream buffer replaces the deltas with the final text once', () => {
  const buf = new StreamBuffer();
  assert.equal(buf.delta('m1', 'Olá '), 'Olá ');
  assert.equal(buf.delta('m1', 'mundo'), 'Olá mundo');
  assert.equal(buf.final('m1', 'Olá mundo'), 'Olá mundo');
  assert.equal(buf.get('m1'), 'Olá mundo');
  // another message keeps its own text
  buf.delta('m2', 'x');
  assert.equal(buf.get('m1'), 'Olá mundo');
  assert.equal(buf.get('m2'), 'x');
  // a final text that differs from the deltas wins
  buf.delta('m3', 'draft');
  assert.equal(buf.final('m3', 'final'), 'final');
});

test('conversation label has title, date and cost', () => {
  const l = conversationLabel({ id: 'abc', title: 'explique isso', started: '2026-11-19T10:05:00+00:00', cost_usd: 0.1 });
  assert.equal(l.title, 'explique isso');
  assert.equal(l.detail, '2026-11-19 10:05 - $0.10');
  assert.equal(conversationLabel({ id: 'abc', title: '', started: null, cost_usd: null }).title, 'conversation abc');
});
