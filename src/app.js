// Page wiring: loads AWS ranges, reads the paste box, shows results and
// exports CSV. All the logic lives in the other modules; this file only
// moves data between them and the DOM.
(function (CTV) {
  'use strict';

  const { input, aws, csv } = CTV;
  const $ = (id) => document.getElementById(id);

  const COLUMNS = [
    { key: 'input', label: 'Your entry' },
    { key: 'addresses', label: 'Addresses' },
    { key: 'match', label: 'Match' },
    { key: 'awsPrefix', label: 'AWS prefix' },
    { key: 'regionName', label: 'Region' },
    { key: 'region', label: 'Region code' },
    { key: 'borderGroup', label: 'Border group' },
    { key: 'services', label: 'AWS services' },
  ];

  const state = { data: null, rows: [] };

  // ---- AWS data -------------------------------------------------------

  function useAwsData(json, sourceLabel) {
    state.data = aws.load(json);
    const count = state.data.prefixes.length.toLocaleString();
    $('aws-status').textContent =
      `Loaded ${count} US East / West / GovCloud prefixes from ${sourceLabel}` +
      (state.data.createDate ? `, published ${formatAwsDate(state.data.createDate)}.` : '.');
    $('aws-status').className = 'status ok';
    $('aws-fallback').hidden = true;
    $('run').disabled = false;
  }

  function showAwsError(message) {
    $('aws-status').textContent = message;
    $('aws-status').className = 'status error';
    $('aws-fallback').hidden = false;
  }

  async function fetchAwsData() {
    try {
      const response = await fetch(aws.SOURCE_URL, { cache: 'no-store' });
      if (!response.ok) throw new Error('HTTP ' + response.status);
      useAwsData(await response.json(), 'AWS');
    } catch (err) {
      showAwsError('Could not download AWS ranges (' + err.message + ').');
    }
  }

  function loadAwsFile(file) {
    const reader = new FileReader();
    reader.onload = () => {
      try {
        useAwsData(JSON.parse(reader.result), file.name);
      } catch (err) {
        showAwsError('That file did not load: ' + err.message);
      }
    };
    reader.readAsText(file);
  }

  // "2026-12-16-12-00-00" -> "2026-12-16 12:00 UTC"
  function formatAwsDate(text) {
    const m = /^(\d{4}-\d{2}-\d{2})-(\d{2})-(\d{2})/.exec(text);
    return m ? `${m[1]} ${m[2]}:${m[3]} UTC` : text;
  }

  // ---- Region switches ------------------------------------------------

  function renderRegionOptions() {
    const box = $('region-options');
    for (const group of aws.GROUPS) {
      const label = document.createElement('label');
      const box_ = document.createElement('input');
      box_.type = 'checkbox';
      box_.value = group.id;
      box_.checked = true;
      label.append(box_, ' ' + group.label);
      box.append(label);
    }
  }

  function selectedGroups() {
    return [...$('region-options').querySelectorAll('input:checked')].map((el) => el.value);
  }

  // ---- Run ------------------------------------------------------------

  function run() {
    const parsed = input.parse($('ip-input').value);
    renderParseSummary(parsed);
    if (!parsed.entries.length) {
      $('results').hidden = true;
      return;
    }
    state.rows = aws.match(parsed.entries, state.data, selectedGroups());
    renderResults();
  }

  function renderParseSummary(parsed) {
    const box = $('parse-summary');
    box.replaceChildren();
    box.hidden = false;

    const lead = document.createElement('p');
    lead.textContent = parsed.entries.length
      ? `Read ${plural(parsed.entries.length, 'entry', 'entries')}.`
      : 'No IPv4 addresses found in what was pasted.';
    box.append(lead);

    const notes = [
      [parsed.invalid, 'not valid addresses'],
      [parsed.unsupported, 'IPv6, not checked yet'],
      [parsed.ignored, 'not addresses, skipped'],
    ];
    for (const [items, label] of notes) {
      if (!items.length) continue;
      const details = document.createElement('details');
      const summary = document.createElement('summary');
      summary.textContent = `${items.length} ${label}`;
      const list = document.createElement('p');
      list.className = 'mono';
      list.textContent = items.join('  ');
      details.append(summary, list);
      box.append(details);
    }
  }

  function renderResults() {
    const hideUnmatched = $('hide-unmatched').checked;
    const rows = hideUnmatched ? state.rows.filter((r) => r.match !== 'No match') : state.rows;

    const headRow = $('results-head-row');
    headRow.replaceChildren(...COLUMNS.map((c) => cellEl('th', c.label)));

    const body = $('results-body');
    body.replaceChildren(...rows.map((row) => {
      const tr = document.createElement('tr');
      if (row.match === 'No match') tr.className = 'unmatched';
      tr.append(...COLUMNS.map((c) => cellEl('td', c.key === 'addresses' ? row[c.key].toLocaleString() : row[c.key])));
      return tr;
    }));

    renderTotals();
    $('results').hidden = false;
  }

  function renderTotals() {
    const entries = new Set(state.rows.map((r) => r.input));
    const matched = new Set(state.rows.filter((r) => r.match !== 'No match').map((r) => r.input));
    const byRegion = new Map();
    for (const r of state.rows) {
      if (r.match === 'No match') continue;
      if (!byRegion.has(r.regionName)) byRegion.set(r.regionName, new Set());
      byRegion.get(r.regionName).add(r.input);
    }

    const parts = [`${matched.size} of ${plural(entries.size, 'entry', 'entries')} in AWS`];
    for (const [name, set] of [...byRegion].sort()) parts.push(`${name}: ${set.size}`);
    $('totals').replaceChildren(...parts.map((text, i) => {
      const span = document.createElement('span');
      span.className = i === 0 ? 'total main' : 'total';
      span.textContent = text;
      return span;
    }));
  }

  // ---- Export ---------------------------------------------------------

  function exportCsv() {
    const listDate = state.data.createDate ? formatAwsDate(state.data.createDate) : '';
    const rows = state.rows.map((r) => ({ ...r, awsListDate: listDate }));
    const columns = [...COLUMNS, { key: 'awsListDate', label: 'AWS list published' }];
    const blob = new Blob(['\ufeff' + csv.toCsv(rows, columns)], { type: 'text/csv;charset=utf-8' });
    const link = document.createElement('a');
    link.href = URL.createObjectURL(blob);
    link.download = `cloudterrainview-${timestamp()}.csv`;
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  }

  function timestamp() {
    const d = new Date();
    const pad = (n) => String(n).padStart(2, '0');
    return `${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(d.getDate())}-${pad(d.getHours())}${pad(d.getMinutes())}`;
  }

  // ---- Theme ----------------------------------------------------------
  // Graphite unless the viewer picked another; the pick is remembered in this
  // browser when storage is available, and ignored quietly when it isn't.

  const THEMES = ['graphite', 'light'];
  const THEME_KEY = 'cloudterrainview-theme';

  function applyTheme(name) {
    const theme = THEMES.includes(name) ? name : THEMES[0];
    document.documentElement.dataset.theme = theme;
    for (const btn of document.querySelectorAll('[data-theme-choice]')) {
      btn.setAttribute('aria-pressed', String(btn.dataset.themeChoice === theme));
    }
    return theme;
  }

  function initTheme() {
    let saved = null;
    try { saved = localStorage.getItem(THEME_KEY); } catch (_) { /* storage blocked */ }
    applyTheme(saved);
    for (const btn of document.querySelectorAll('[data-theme-choice]')) {
      btn.addEventListener('click', () => {
        const theme = applyTheme(btn.dataset.themeChoice);
        try { localStorage.setItem(THEME_KEY, theme); } catch (_) { /* storage blocked */ }
      });
    }
  }

  // ---- Helpers --------------------------------------------------------

  function cellEl(tag, text) {
    const el = document.createElement(tag);
    el.textContent = text === undefined || text === null ? '' : String(text);
    return el;
  }

  function plural(n, one, many) {
    return `${n.toLocaleString()} ${n === 1 ? one : many}`;
  }

  // ---- Start ----------------------------------------------------------

  initTheme();
  renderRegionOptions();
  $('run').addEventListener('click', run);
  $('clear').addEventListener('click', () => {
    $('ip-input').value = '';
    $('parse-summary').hidden = true;
    $('results').hidden = true;
  });
  $('export').addEventListener('click', exportCsv);
  $('hide-unmatched').addEventListener('change', renderResults);
  $('aws-file').addEventListener('change', (e) => e.target.files[0] && loadAwsFile(e.target.files[0]));
  $('ip-input').addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && (e.ctrlKey || e.metaKey) && !$('run').disabled) run();
  });
  fetchAwsData();
})(window.CTV);
