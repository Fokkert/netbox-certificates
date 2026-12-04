(() => {
function initialize() {
 const select = document.querySelector('[name="channel_type"]');
 if (!select || select.dataset.channelReady) return;
 select.dataset.channelReady = 'true';
 const groups = [['email', 'smtp_host'], ['webhook', 'webhook_url'], ['mattermost', 'mattermost_url']].map(([type, name]) => [type, document.querySelector(`[name="${name}"]`)?.closest('.field-group')]);
 function update() {
  for (const [type, group] of groups) {
   if (!group) continue;
   const active = select.value === type;
   group.hidden = !active;
   group.querySelectorAll('input, select, textarea, button').forEach(field => {
    if (field.dataset.originalRequired === undefined) field.dataset.originalRequired = String(field.required);
    field.disabled = !active;
    field.required = active && field.dataset.originalRequired === 'true';
    if (field.tomselect) active ? field.tomselect.enable() : field.tomselect.disable();
   });
  }
 }
 select.addEventListener('change', update);
 update();
}
initialize();
document.addEventListener('htmx:afterSwap', initialize);
})();
