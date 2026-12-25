// web-ux S4 (checks C36, C39): the lines of a proposed diff and the copy button, proved in Node.
import test from 'node:test';
import assert from 'node:assert/strict';

import { copyText, diffLines } from '../../src/assay/web/static/format.js';

const DIFF = '--- a/src/app.py\n+++ b/src/app.py\n@@ -1,2 +1,2 @@\n-print("a")\n+print("b")\n keep\n';

test('diff lines get one class each, not only a colour', () => {
  const lines = diffLines(DIFF);
  assert.deepEqual(lines.map((l) => l.cls), ['hdr', 'hdr', 'hunk', 'del', 'add', 'ctx']);
  assert.equal(lines[3].text, '-print("a")');
  assert.equal(lines[4].text, '+print("b")');
  assert.equal(lines.length, 6); // the trailing newline adds no empty line
});

test('hostile diff text stays text', () => {
  const lines = diffLines('+<img src=x onerror=alert(1)>\n-<script>alert(1)</script>');
  assert.equal(lines[0].text, '+<img src=x onerror=alert(1)>');
  assert.equal(lines[0].cls, 'add');
  assert.equal(lines[1].cls, 'del');
});

test('copy writes the diff to the clipboard and reports success', async () => {
  const seen = [];
  const ok = await copyText(DIFF, { writeText: async (text) => { seen.push(text); } });
  assert.equal(ok, true);
  assert.deepEqual(seen, [DIFF]);
});

test('copy reports failure when the clipboard refuses or is missing', async () => {
  const refused = await copyText(DIFF, { writeText: async () => { throw new Error('denied'); } });
  assert.equal(refused, false);
  assert.equal(await copyText(DIFF, undefined), false);
  assert.equal(await copyText(DIFF, {}), false);
});
