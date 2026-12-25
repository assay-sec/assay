// The words for a finding's state, one function for every place that shows it (the drawer, the finding
// page, the tables, the filters): the same text and the same case everywhere. The case is the
// translation's own; no stylesheet rule may change it.
import { t } from './i18n.js';

export function stateLabel(state) {
  return t('fstate_' + state);
}
