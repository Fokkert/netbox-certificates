// Keep files and passwords in the original form. Only counts enter the dialog.
(() => {
  const button = document.querySelector('[data-transfer-preview]');
  if (!button || !window.HTMLDialogElement || !button.form) return;
  const form = button.form;
  button.hidden = false;

  button.addEventListener('click', async () => {
    if (!form.reportValidity()) return;
    const dialog = document.createElement('dialog');
    dialog.className = 'border-0 p-0 rounded shadow bg-body text-body';
    dialog.style.width = 'min(32rem, 94vw)';
    dialog.setAttribute('aria-label', 'Transfer preview');
    const status = document.createElement('p');
    status.className = 'm-4';
    status.setAttribute('role', 'status');
    status.textContent = 'Validating…';
    dialog.append(status);
    document.body.append(dialog);
    const controller = new AbortController();
    dialog.addEventListener('close', () => {
      controller.abort();
      dialog.remove();
      button.focus();
    }, {once: true});
    dialog.showModal();

    try {
      const data = new FormData(form);
      data.set('preview', '1');
      const response = await fetch(form.action, {
        method: 'POST', body: data, mode: 'same-origin', signal: controller.signal,
      });
      if (response.redirected || !response.ok) throw new Error();
      const doc = new DOMParser().parseFromString(await response.text(), 'text/html');
      const preview = doc.getElementById('transfer-preview');
      if (!preview) {
        const errors = doc.querySelectorAll('.invalid-feedback, .errorlist, .alert-danger, .form-text.text-danger[role=alert]');
        status.textContent = Array.from(errors, el => el.textContent.trim()).filter(Boolean).join(' ');
        throw new Error();
      }
      if (!dialog.open) return;
      dialog.replaceChildren(preview);
      dialog.setAttribute('aria-labelledby', 'transfer-preview-title');
      const cancel = preview.querySelector('[data-cancel]');
      cancel.addEventListener('click', () => dialog.close());
      preview.querySelector('[data-proceed]').addEventListener('click', () => {
        dialog.close();
        // Submit normally so the server validates permissions and inputs again.
        form.requestSubmit();
      }, {once: true});
      cancel.focus();
    } catch (error) {
      if (!dialog.open) return;
      status.classList.add('text-danger');
      if (!status.textContent || status.textContent === 'Validating…') {
        status.textContent = 'Preview failed. Check your input and try again.';
      }
      const close = document.createElement('button');
      close.type = 'button';
      close.className = 'btn btn-outline-secondary m-3 mt-0';
      close.textContent = 'Close';
      close.addEventListener('click', () => dialog.close());
      dialog.append(close);
      close.focus();
    }
  });
})();
