// The texts of the page (web-ux, language consistency). The server owns the tables
// (assay.web.i18n) and `assay web --lang` picks the language; the page loads the active table once
// with `loadStrings()` and `t(key, values)` fills the `{fields}`. Every result goes into the page
// with textContent. No DOM access here, so Node proves it.

let table = {};

export function setStrings(strings) {
  table = strings && typeof strings === 'object' ? strings : {};
}

export function t(key, values) {
  let text = Object.prototype.hasOwnProperty.call(table, key) ? String(table[key]) : key;
  if (values) {
    for (const name of Object.keys(values)) text = text.split('{' + name + '}').join(String(values[name]));
  }
  return text;
}

// The texts the server writes (its refusals) are English; the page maps the known ones to the
// active language here, in the page, and shows any other text as it came. Each entry is
// [pattern, key, names of the captured groups].
const SERVER_TEXTS = [
  [/^unknown conversation$/, 'srv_unknown_chat', []],
  [/^unknown action$/, 'srv_unknown_action', []],
  [/^unknown run$/, 'srv_unknown_run', []],
  [/^unknown finding$/, 'srv_unknown_finding', []],
  [/^no open test session$/, 'srv_no_session', []],
  [/^no such proposal waiting$/, 'srv_no_proposal', []],
  [/^a reply is in flight$/, 'srv_reply_busy', []],
  [/^a task is running$/, 'srv_task_busy', []],
  [/^a test session is already in use$/, 'srv_session_busy', []],
  [/^nothing is waiting for that$/, 'srv_nothing_waiting', []],
  [/^the conversation is stopped: (.*)$/s, 'srv_stopped', ['reason']],
  [/^the message is empty$/, 'srv_empty_message', []],
  [/^the finding is no longer in this run$/, 'srv_finding_gone', []],
  [/^this conversation was not created by this Assay/, 'srv_untrusted', []],
  [/^install Claude Code and log in/, 'srv_no_claude', []],
];

export function serverText(message) {
  const text = String(message);
  for (const [pattern, key, names] of SERVER_TEXTS) {
    const m = pattern.exec(text);
    if (m && Object.prototype.hasOwnProperty.call(table, key)) {
      const values = {};
      names.forEach((name, i) => { values[name] = m[i + 1]; });
      return t(key, values);
    }
  }
  return text;
}

export async function loadStrings() {
  try {
    const res = await fetch('/api/ui', { credentials: 'same-origin' });
    const data = await res.json();
    setStrings(data.strings);
    return data.lang || 'en';
  } catch (e) {
    setStrings({});
    return 'en';
  }
}
