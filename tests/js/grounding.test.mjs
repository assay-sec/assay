// grounding S4 (criterion 45): the pure rules of the evidence chip on the finding page.
import test from 'node:test';
import assert from 'node:assert/strict';

import { evidenceBlock } from '../../src/assay/web/static/finding-model.js';

test('evidence block: status, confidence and gaps from the advisory', () => {
  const block = evidenceBlock({
    grounding: { advisory: { status: 'partial', confidence: 'medium', gaps: ['single_tool'] } },
  });
  assert.deepEqual(block, { status: 'partial', confidence: 'medium', gaps: ['single_tool'] });
});

test('evidence block: no grounding is null, never a guessed verdict', () => {
  assert.equal(evidenceBlock({}), null);
  assert.equal(evidenceBlock({ grounding: {} }), null);
  assert.equal(evidenceBlock(null), null);
});
