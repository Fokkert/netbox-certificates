// Scoped to this plugin's NetBox catalog detail page. Row labels are translated.
(() => {
  const table = document.querySelector('#overview table.attr-table');
  if (!table || table.rows.length !== 8) return;
  const cells = Array.from(table.rows, row => row.querySelector('td'));
  if (!cells.every(Boolean) || cells[0].textContent.trim() !== 'NetBox Certificates') return;
  const {homepage, license, description} = document.currentScript.dataset;
  const link = document.createElement('a');
  link.href = homepage;
  link.textContent = homepage;
  cells[3].replaceChildren(link);
  cells[4].textContent = license;
  cells[5].textContent = description;
})();
