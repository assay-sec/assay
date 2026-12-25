// What the pages say about the code of a finding, as plain data so Node can prove it. The /code route
// answers `{available:false, reason}` for `?soft=1` when the file cannot be shown for a reason that is
// not a refusal; a refusal (a credentials file, an internal folder) is still a 422.

const REASON_KEYS = {
  not_found: 'code_unavailable',
  too_large: 'code_too_large',
  line_past_end: 'code_line_past_end',
  unreadable: 'code_unreadable',
  scan_unavailable: 'code_scan_unavailable',
};

// { show: 'excerpt' } for an excerpt, or { show: 'message', key } with the i18n key to say. An unknown
// reason still gets a plain sentence, never the server's English.
export function codeLookup(answer) {
  if (answer && answer.available === false) {
    return { show: 'message', key: REASON_KEYS[answer.reason] || 'code_unavailable' };
  }
  return { show: 'excerpt' };
}

// The words for a failed request: a 422 about a missing file and line, a 422 refusal, or any other error
// (whose text is kept in `reason`). Returns { key, reason? }.
export function codeFailure(err, noFileKey) {
  const text = (err && (err.raw || err.message)) || '';
  if (err && err.status === 422) {
    return /no file and line/.test(text) ? { key: noFileKey } : { key: 'code_refused' };
  }
  return { key: 'code_failed', reason: (err && err.message) || '' };
}
