// review P10: the server's refusals are English; the page maps the known ones to the active language.
import test from 'node:test';
import assert from 'node:assert/strict';

import { serverText, setStrings } from '../../src/assay/web/static/i18n.js';

test('server texts map to the active language and unknown ones pass through', () => {
  setStrings({
    srv_reply_busy: 'uma resposta está em andamento',
    srv_stopped: 'a conversa parou: {reason}',
  });
  assert.equal(serverText('a reply is in flight'), 'uma resposta está em andamento');
  assert.equal(
    serverText('the conversation is stopped: max steps\nreached'),
    'a conversa parou: max steps\nreached',
  );
  assert.equal(serverText('something nobody mapped'), 'something nobody mapped');
  setStrings({}); // a table without the key: the original text stays
  assert.equal(serverText('a reply is in flight'), 'a reply is in flight');
});
