if (!window.certificateEntryControls) {
window.certificateEntryControls = true;
document.addEventListener('click', event => {
 const add = event.target.closest('[data-add-row]');
 const remove = event.target.closest('[data-remove-row]');
 if (add) {
  const row = add.closest('[data-entry-list]').querySelector('[data-entry-row]').cloneNode(true);
  row.querySelectorAll('input').forEach(input => {input.value = ''; input.removeAttribute('id');});
  row.querySelectorAll('select').forEach(select => {select.selectedIndex = 0; select.removeAttribute('id');});
  add.before(row); row.querySelector('input').focus();
 }
 if (remove) {
  const list = remove.closest('[data-entry-list]');
  if (list.querySelectorAll('[data-entry-row]').length > 1) remove.closest('[data-entry-row]').remove();
  else remove.closest('[data-entry-row]').querySelectorAll('input').forEach(input => input.value = '');
 }
});
}
