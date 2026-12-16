// Rows -> CSV text. Cells that a spreadsheet would treat as a formula
// (starting with = + - @ or a tab/CR) are prefixed with a quote so the
// export can't run anything when opened in Excel.
(function (root) {
  'use strict';

  function cell(value) {
    let text = value === null || value === undefined ? '' : String(value);
    if (/^[=+\-@\t\r]/.test(text)) text = "'" + text;
    return /[",\r\n]/.test(text) ? '"' + text.replace(/"/g, '""') + '"' : text;
  }

  // columns: [{ key, label }]
  function toCsv(rows, columns) {
    const lines = [columns.map((c) => cell(c.label)).join(',')];
    for (const row of rows) lines.push(columns.map((c) => cell(row[c.key])).join(','));
    return lines.join('\r\n') + '\r\n';
  }

  const api = { toCsv };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else (root.CTV = root.CTV || {}).csv = api;
})(this);
