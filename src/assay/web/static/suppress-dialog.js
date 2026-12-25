// The two dialogs of the finding page that change the gate (suppressions S4): "Suppress" (status,
// reason, until, owner) and "Remove suppression" (a confirmation). Both are modal dialogs of the
// palette: the focus moves in and back. The server validates (the same rules as the CLI); its
// message is shown inside the dialog, which stays open with what the user typed. Every text goes in
// with textContent.
import { add, button, h } from './dom.js';
import { t } from './i18n.js';
import { modal } from './palette.js';
import { defaultUntil, formBody, markFromEntry, STATUSES } from './suppress-model.js';

function field(label, control) {
  const row = h('label', 'sup-field');
  add(row, h('span', 'sup-label', label), control);
  return row;
}

// ctx: { api(method, path, body) }; finding: { id, title }; done(mark) runs after the save.
export function openSuppressDialog(ctx, finding, done) {
  const { dialog, close } = modal(t('sup_title'), 'help sup-dialog');
  add(dialog, add(h('div', 'dialog-head'), h('h2', null, t('sup_title'))));
  add(dialog, h('p', 'sup-finding mono', finding.title));
  add(dialog, h('p', 'sup-warning', t('sup_warning')));
  const status = h('select');
  for (const v of STATUSES) {
    const opt = h('option', null, t('status_' + v));
    opt.value = v;
    add(status, opt);
  }
  const reason = h('textarea', 'sup-reason');
  reason.rows = 3;
  reason.maxLength = 500;
  reason.required = true;
  reason.placeholder = t('sup_reason_placeholder');
  const until = h('input');
  until.type = 'date';
  until.value = defaultUntil(status.value);
  const owner = h('input');
  owner.type = 'text';
  owner.maxLength = 64;
  status.addEventListener('change', () => {
    until.value = defaultUntil(status.value);
  });
  const error = h('p', 'sup-error');
  error.setAttribute('role', 'alert');
  const save = button(t('sup_confirm'), { cls: 'btn primary' });
  const cancel = button(t('sup_cancel'), { cls: 'btn', onClick: close });
  add(dialog, field(t('sup_status'), status), field(t('sup_reason'), reason),
    field(t('sup_until'), until), h('p', 'muted fp-hint', t('sup_until_hint')),
    field(t('sup_owner'), owner), error, add(h('div', 'sup-actions'), cancel, save));
  // the owner is the system user the server knows; a failure leaves the field empty
  ctx.api('GET', '/api/suppressions').then((data) => {
    if (!owner.value && data && data.owner) owner.value = data.owner;
  }).catch(() => {});
  save.addEventListener('click', async () => {
    error.textContent = '';
    save.disabled = true;
    try {
      const entry = await ctx.api('PUT', '/api/suppressions', formBody(finding.id, {
        status: status.value, reason: reason.value, until: until.value, owner: owner.value,
      }));
      close();
      done(markFromEntry(entry));
    } catch (e) {
      error.textContent = e.message; // the dialog stays open with what was typed
      save.disabled = false;
    }
  });
  reason.focus();
}

// mark: the finding's suppression mark; done() runs after the removal.
export function openRemoveDialog(ctx, mark, done) {
  const { dialog, close } = modal(t('sup_remove_title'), 'help sup-dialog');
  add(dialog, add(h('div', 'dialog-head'), h('h2', null, t('sup_remove_title'))));
  add(dialog, h('p', null, t('sup_remove_confirm')));
  const error = h('p', 'sup-error');
  error.setAttribute('role', 'alert');
  const yes = button(t('sup_remove'), { cls: 'btn primary' });
  const no = button(t('sup_cancel'), { cls: 'btn', onClick: close });
  add(dialog, error, add(h('div', 'sup-actions'), no, yes));
  yes.addEventListener('click', async () => {
    yes.disabled = true;
    try {
      await ctx.api('DELETE', '/api/suppressions/' + encodeURIComponent(mark.id));
      close();
      done();
    } catch (e) {
      error.textContent = e.message;
      yes.disabled = false;
    }
  });
  no.focus();
}
