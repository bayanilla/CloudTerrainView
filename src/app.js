// Page wiring: loads AWS ranges, reads the paste box, runs the opt-in
// reverse DNS, shows results and exports CSV. All the logic lives in the other modules; this file only
// moves data between them and the DOM.
(function (CTV) {
  'use strict';

  const { input, aws, csv, rdns, rdnsPlan } = CTV;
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
  const RDNS_COLUMNS = [
    { key: 'ip', label: 'IP', mono: true },
    { key: 'ptr', label: 'PTR hostname', mono: true },
    { key: 'hostType', label: 'Hostname type' },
  ];

  // rdns: finished reverse DNS run { planned, results, resolver, stopped }, or null.
  // lookup: AbortController of the run in progress, or null.
  const state = { data: null, rows: [], rdns: null, lookup: null };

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

  function renderResolverOptions() {
    $('rdns-resolver').replaceChildren(...rdns.RESOLVERS.map((r) => {
      const option = document.createElement('option');
      option.value = r.id;
      option.textContent = r.label;
      return option;
    }));
  }

  function selectedGroups() {
    return [...$('region-options').querySelectorAll('input:checked')].map((el) => el.value);
  }

  // ---- Run ------------------------------------------------------------

  function run() {
    stopReverseDns();
    state.lookup = null; // let any lookup still finishing know it was replaced
    state.rdns = null;
    $('rdns-progress').hidden = true;
    const parsed = input.parse($('ip-input').value);
    renderParseSummary(parsed);
    if (!parsed.entries.length) {
      $('results').hidden = true;
      return;
    }
    state.rows = aws.match(parsed.entries, state.data, selectedGroups());
    renderResults();
    if ($('rdns-enable').checked) runReverseDns();
  }

  // ---- Reverse DNS (opt-in) -------------------------------------------

  async function runReverseDns() {
    const planned = rdnsPlan.plan(state.rows);
    const resolver = $('rdns-resolver').value;
    const controller = new AbortController();
    state.lookup = controller;
    showRdnsStatus(`Reverse DNS: 0 / ${planned.ips.length.toLocaleString()}`, true);
    const results = await rdns.lookupAll(planned.ips, {
      resolver,
      fetch: window.fetch.bind(window),
      signal: controller.signal,
      onProgress: (done, total) => showRdnsStatus(`Reverse DNS: ${done.toLocaleString()} / ${total.toLocaleString()}`, true),
    });
    if (state.lookup !== controller) return; // a newer check replaced this one
    state.lookup = null;
    state.rdns = { planned, results, resolver, stopped: controller.signal.aborted };
    showRdnsStatus(rdnsSummary(state.rdns), false);
    renderResults();
  }

  function stopReverseDns() {
    if (state.lookup) state.lookup.abort();
  }

  function showRdnsStatus(text, running) {
    $('rdns-status').textContent = text;
    $('rdns-stop').hidden = !running;
    $('rdns-progress').hidden = false;
  }

  function rdnsSummary({ planned, results, resolver, stopped }) {
    const name = rdns.RESOLVERS.find((r) => r.id === resolver).label;
    const parts = [`Reverse DNS via ${name}: ${results.size.toLocaleString()} of ${plural(planned.ips.length, 'address', 'addresses')} looked up` +
      (stopped ? ', stopped early.' : '.')];
    const { tooLarge, overCap } = planned.skipped;
    if (tooLarge) parts.push(`${plural(tooLarge, 'block', 'blocks')} larger than ${rdnsPlan.LIMITS.maxBlockSize} addresses not expanded.`);
    if (overCap) parts.push(`${plural(overCap, 'block', 'blocks')} skipped at the ${rdnsPlan.LIMITS.maxLookups.toLocaleString()} lookup limit.`);
    const reasons = new Set([...results.values()].filter((r) => r.detail).map((r) => r.detail));
    if (reasons.size) parts.push(`Failures: ${[...reasons].join(', ')}.`);
    return parts.join(' ');
  }

  // What the table and CSV show: plain match rows, or one row per
  // looked-up IP once reverse DNS has run.
  function view() {
    if (!state.rdns) return { rows: state.rows, columns: COLUMNS };
    return {
      rows: rdnsPlan.expand(state.rows, state.rdns.planned, state.rdns.results),
      columns: [...COLUMNS, ...RDNS_COLUMNS],
    };
  }

  function renderParseSummary(parsed) {
    const box = $('parse-summary');
    box.replaceChildren();
    box.hidden = false;

    const lead = document.createElement('p');
    lead.textContent = parsed.entries.length
      ? `Read ${plural(parsed.entries.length, 'entry', 'entries')}.`
      : 'No IP addresses found in what was pasted.';
    box.append(lead);

    const notes = [
      [parsed.invalid, 'not valid addresses'],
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
    const { rows: all, columns } = view();
    const rows = hideUnmatched ? all.filter((r) => r.inAws) : all;

    const headRow = $('results-head-row');
    headRow.replaceChildren(...columns.map((c) => cellEl('th', c.label)));

    const body = $('results-body');
    body.replaceChildren(...rows.map((row) => {
      const tr = document.createElement('tr');
      if (!row.inAws) tr.className = 'unmatched';
      if (row.hostType === rdns.TYPES.GENERIC_EC2) tr.className = 'generic';
      tr.append(...columns.map((c) => {
        const td = cellEl('td', c.key === 'addresses' ? row[c.key].toLocaleString() : row[c.key]);
        if (c.mono) td.className = 'mono';
        return td;
      }));
      return tr;
    }));

    renderTotals();
    $('results').hidden = false;
  }

  function renderTotals() {
    const entries = new Set(state.rows.map((r) => r.input));
    const matched = new Set(state.rows.filter((r) => r.inAws).map((r) => r.input));
    const byRegion = new Map();
    for (const r of state.rows) {
      if (!r.inAws) continue;
      if (!byRegion.has(r.regionName)) byRegion.set(r.regionName, new Set());
      byRegion.get(r.regionName).add(r.input);
    }

    const parts = [`${matched.size} of ${plural(entries.size, 'entry', 'entries')} in AWS`];
    for (const [name, set] of [...byRegion].sort()) parts.push(`${name}: ${set.size}`);
    const chips = parts.map((text, i) => chipEl(text, i === 0 ? 'total main' : 'total'));
    if (state.rdns) chips.push(...rdnsChips(rdnsPlan.count(state.rdns.results)));
    $('totals').replaceChildren(...chips);
  }

  // The generic EC2 count is always shown (zero is a finding too); the
  // other hostname types only when present.
  function rdnsChips(counts) {
    const { TYPES } = rdns;
    const chips = [chipEl(`Generic EC2 hostnames: ${(counts[TYPES.GENERIC_EC2] || 0).toLocaleString()}`, 'total generic')];
    for (const [type, label] of [[TYPES.CUSTOM, 'Custom hostnames'], [TYPES.AWS_SERVICE, 'AWS service hostnames'],
      [TYPES.NO_PTR, 'No PTR'], [TYPES.FAILED, 'Lookups failed']]) {
      if (counts[type]) chips.push(chipEl(`${label}: ${counts[type].toLocaleString()}`, 'total'));
    }
    return chips;
  }

  function chipEl(text, className) {
    const span = document.createElement('span');
    span.className = className;
    span.textContent = text;
    return span;
  }

  // ---- Export ---------------------------------------------------------

  function exportCsv() {
    const listDate = state.data.createDate ? formatAwsDate(state.data.createDate) : '';
    const { rows: viewRows, columns: viewColumns } = view();
    const rows = viewRows.map((r) => ({ ...r, awsListDate: listDate }));
    const columns = [...viewColumns, { key: 'awsListDate', label: 'AWS list published' }];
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
  renderResolverOptions();
  $('run').addEventListener('click', run);
  $('rdns-stop').addEventListener('click', stopReverseDns);
  $('clear').addEventListener('click', () => {
    stopReverseDns();
    state.lookup = null;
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
