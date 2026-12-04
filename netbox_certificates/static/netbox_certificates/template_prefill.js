document.addEventListener('DOMContentLoaded', () => {
  const selector = document.querySelector('#id_template');
  if (!selector) return;
  let generation = 0;
  selector.addEventListener('change', async () => {
    const current = ++generation;
    if (!selector.value) return;
    const root = document.querySelector('script[data-template-api]')?.dataset.templateApi;
    if (!root) return;
    try {
      const response = await fetch(`${root}${encodeURIComponent(selector.value)}/`, {credentials: 'same-origin', headers: {'Accept': 'application/json'}});
      if (!response.ok || current !== generation) return;
      const data = await response.json();
      const existing = document.querySelector('#id_existing_private_key')?.value;
      for (const [name, value] of Object.entries(data.defaults || {})) {
        if (existing && ['key_algorithm', 'rsa_bits', 'ec_curve'].includes(name)) continue;
        const field = document.getElementById(`id_${name}`);
        if (!field || field.type === 'password' || field.type === 'hidden') continue;
        if (field.type === 'checkbox') field.checked = Boolean(value);
        else field.value = Array.isArray(value) ? value.join('\n') : value;
        field.dispatchEvent(new Event('change', {bubbles: true}));
      }
    } catch (_) {
      // The selected template is also resolved and validated on submission.
    }
  });
});
