// What the assistant column shows before the first message (web-redesign V10): a short intro, up to
// four prompts that fit the view the user is on, and the driver and ceilings a new conversation
// would use. A prompt only fills the composer; nothing is sent until the user presses Send. Every
// text goes in with textContent.
import { add, h } from './dom.js';
import { t } from './i18n.js';

const FOR_VIEW = {
  overview: ['sug_critical', 'sug_changed', 'sug_exploitable'],
  runs: ['sug_changed', 'sug_critical', 'sug_summarize'],
  finding: ['sug_explain', 'sug_how_fix', 'sug_false_positive', 'sug_other_runs'],
};
const FOR_LIST = ['sug_fix_first', 'sug_summarize', 'sug_exploitable'];
export const MAX_SUGGESTIONS = 4;

// The message keys of the prompts for a view: the findings lists and the tabs share one set.
export function suggestionKeys(view) {
  return (FOR_VIEW[view] || FOR_LIST).slice(0, MAX_SUGGESTIONS);
}

// The line under the prompts from GET /api/assistant: the driver and the ceilings of a new
// conversation, or why there is none.
export function driverLine(info) {
  if (!info) return '';
  if (!info.driver) return t('assistant_no_driver', { reason: info.reason || '' });
  const model = info.model ? ' (' + info.model + ')' : '';
  const usd = typeof info.max_usd === 'number' ? '$' + info.max_usd.toFixed(2) : t('assistant_no_cost_cap');
  return t('assistant_driver', {
    driver: info.driver + (info.is_default ? t('assistant_driver_default') : ''),
    model,
    usd,
    minutes: info.max_minutes,
    steps: info.max_steps,
  });
}

// opts: { view(), fill(text), loadDriver() -> Promise of the assistant info }. `redraw()` repaints
// the prompts for the current view (the hash changed); the driver line is read once.
export function createEmptyState(opts) {
  const el = h('div', 'chat-empty');
  const intro = h('p', 'chat-empty-intro', t('assistant_intro'));
  const label = h('p', 'chat-empty-label muted', t('assistant_try'));
  const list = h('div', 'chat-suggest');
  const driver = h('p', 'chat-empty-driver muted');
  add(el, intro, label, list, driver);

  function redraw() {
    while (list.firstChild) list.removeChild(list.firstChild);
    for (const key of suggestionKeys(opts.view())) {
      const b = h('button', 'suggest', t(key));
      b.type = 'button';
      b.addEventListener('click', () => opts.fill(t(key)));
      add(list, b);
    }
  }

  redraw();
  Promise.resolve(opts.loadDriver()).then((info) => {
    driver.textContent = driverLine(info);
  }).catch(() => {});
  return { el, redraw };
}
