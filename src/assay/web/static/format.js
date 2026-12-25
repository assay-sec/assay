// Pure formatting for the assistant column (web-ux S2). No DOM: Node proves it
// (tests/js/format.test.mjs). The page inserts every string it returns with textContent only.

import { t } from './i18n.js';

function money(value) {
  return '$' + Number(value).toFixed(2);
}

function whole(value) {
  const n = Number(value);
  return Number.isInteger(n) ? String(n) : String(Math.round(n * 10) / 10);
}

// The header of the assistant: cost, steps and minutes against the ceilings (criterion 21).
// `usage` is the `usage` object of GET /api/chats/<id>.
export function formatMeter(usage) {
  const cost = usage.cost_usd === null || usage.cost_usd === undefined
    ? t('meter_unknown_cost')
    : usage.max_usd === null || usage.max_usd === undefined
      ? money(usage.cost_usd)
      : t('meter_cost_of', { cost: money(usage.cost_usd), max: money(usage.max_usd) });
  return {
    cost,
    steps: t('meter_steps', { n: whole(usage.steps), max: whole(usage.max_steps) }),
    minutes: t('meter_minutes', { n: whole(Math.round(usage.minutes)), max: whole(usage.max_minutes) }),
  };
}

// The text of each agent message while it streams (criterion 13): deltas are appended per
// message id, and the final `text` of the same id replaces them, so nothing shows twice.
export class StreamBuffer {
  constructor() {
    this.texts = new Map();
  }

  delta(id, piece) {
    this.texts.set(id, (this.texts.get(id) || '') + String(piece));
    return this.texts.get(id);
  }

  final(id, text) {
    this.texts.set(id, String(text));
    return this.texts.get(id);
  }

  get(id) {
    return this.texts.get(id) || '';
  }
}

// A conversation in the list: its title, date and cost (criterion 19).
export function conversationLabel(c) {
  const title = c.title && c.title.length ? c.title : t('chat_fallback_title', { id: c.id });
  const date = c.started ? String(c.started).replace('T', ' ').slice(0, 16) : '';
  const cost = c.cost_usd === null || c.cost_usd === undefined ? '' : ' - ' + money(c.cost_usd);
  return { title, detail: date + cost };
}

// The lines of a proposed diff with a class each (`add`, `del`, `hunk`, `hdr`, `ctx`), so the page
// marks them by more than colour (criterion 36). The text of every line is kept as it came.
export function diffLines(diff) {
  const lines = String(diff).split('\n');
  if (lines.length && lines[lines.length - 1] === '') lines.pop();
  return lines.map((text) => {
    let cls = 'ctx';
    if (text.startsWith('+++') || text.startsWith('---')) cls = 'hdr';
    else if (text.startsWith('@@')) cls = 'hunk';
    else if (text.startsWith('+')) cls = 'add';
    else if (text.startsWith('-')) cls = 'del';
    return { cls, text };
  });
}

// Copy to the clipboard (criterion 39): true when it worked, false when the browser refused or has
// no clipboard, so the page can select the text and say "copy with Ctrl-C".
export async function copyText(text, clipboard) {
  try {
    if (!clipboard || typeof clipboard.writeText !== 'function') return false;
    await clipboard.writeText(String(text));
    return true;
  } catch (e) {
    return false;
  }
}
