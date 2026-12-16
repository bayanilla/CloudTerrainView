// Page wiring: loads AWS ranges, reads the paste box, runs the opt-in
// reverse DNS and Shodan lookups, shows results and exports CSV. All the logic lives in the other modules; this file only
// moves data between them and the DOM.
(function (CTV) {
  'use strict';

  const { input, aws, csv, rdns, rdnsPlan, shodan } = CTV;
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
  const SHODAN_COLUMNS = [
    { key: 'shodan', label: 'Shodan' },
    { key: 'ports', label: 'Open ports', mono: true },
    { key: 'cves', label: 'Known CVEs', mono: true },
    { key: 'shodanTags', label: 'Shodan tags' },
    { key: 'shodanHostnames', label: 'Shodan hostnames', mono: true },
  ];
  // Only the Shodan API (with a key) knows these.
  const SHODAN_API_COLUMNS = [
    { key: 'shodanOrg', label: 'Shodan org' },
    { key: 'shodanLastSeen', label: 'Shodan last seen' },
  ];

  // lookups: finished lookup run { planned, rdns, shodan, stopped }, or null;
  //   rdns is { results, resolver } and shodan is { results, withKey }, each null if
  //   that lookup was off.
  // lookup: AbortController of the run in progress, or null.
  const state = { data: null, rows: [], lookups: null, lookup: null };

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
    stopLookups();
    state.lookup = null; // let any lookup still finishing know it was replaced
    state.lookups = null;
    $('rdns-progress').hidden = true;
    const parsed = input.parse($('ip-input').value);
    renderParseSummary(parsed);
    if (!parsed.entries.length) {
      $('results').hidden = true;
      return;
    }
    state.rows = aws.match(parsed.entries, state.data, selectedGroups());
    renderResults();
    const wantRdns = $('rdns-enable').checked;
    const wantShodan = $('shodan-enable').checked;
    if (wantRdns || wantShodan) runLookups(wantRdns, wantShodan);
  }

  // ---- Reverse DNS and Shodan (opt-in) -------------------------------
  // Both look up the same planned addresses, side by side, and one Stop
  // button ends both.

  async function runLookups(wantRdns, wantShodan) {
    const planned = rdnsPlan.plan(state.rows);
    const resolver = $('rdns-resolver').value;
    const apiKey = $('shodan-key').value.trim();
    const controller = new AbortController();
    state.lookup = controller;
    const total = planned.ips.length;
    const done = { rdns: 0, shodan: 0 };
    const progress = () => {
      const parts = [];
      if (wantRdns) parts.push(`Reverse DNS: ${done.rdns.toLocaleString()} / ${total.toLocaleString()}`);
      if (wantShodan) parts.push(`Shodan: ${done.shodan.toLocaleString()} / ${total.toLocaleString()}`);
      showLookupStatus(parts.join(' · '), true);
    };
    progress();
    const fetchFn = window.fetch.bind(window);
    const [rdnsResults, shodanResults] = await Promise.all([
      wantRdns ? rdns.lookupAll(planned.ips, {
        resolver, fetch: fetchFn, signal: controller.signal, onProgress: (n) => { done.rdns = n; progress(); },
      }) : null,
      wantShodan ? shodan.lookupAll(planned.ips, {
        apiKey, fetch: fetchFn, signal: controller.signal, onProgress: (n) => { done.shodan = n; progress(); },
      }) : null,
    ]);
    if (state.lookup !== controller) return; // a newer check replaced this one
    state.lookup = null;
    state.lookups = {
      planned,
      rdns: rdnsResults && { results: rdnsResults, resolver },
      shodan: shodanResults && { results: shodanResults, withKey: Boolean(apiKey) },
      stopped: controller.signal.aborted,
    };
    showLookupStatus(lookupSummary(state.lookups), false);
    renderResults();
  }

  function stopLookups() {
    if (state.lookup) state.lookup.abort();
  }

  function showLookupStatus(text, running) {
    $('rdns-status').textContent = text;
    $('rdns-stop').hidden = !running;
    $('rdns-progress').hidden = false;
  }

  function failureReasons(results) {
    return [...new Set([...results.values()].filter((r) => r.detail).map((r) => r.detail))];
  }

  function lookupSummary({ planned, rdns: r, shodan: sh, stopped }) {
    const total = plural(planned.ips.length, 'address', 'addresses');
    const parts = [];
    if (r) {
      const name = rdns.RESOLVERS.find((x) => x.id === r.resolver).label;
      parts.push(`Reverse DNS via ${name}: ${r.results.size.toLocaleString()} of ${total} looked up.`);
      const reasons = failureReasons(r.results);
      if (reasons.length) parts.push(`Reverse DNS failures: ${reasons.join(', ')}.`);
    }
    if (sh) {
      parts.push(`${sh.withKey ? 'Shodan API (your key)' : 'Shodan InternetDB'}: ${sh.results.size.toLocaleString()} of ${total} looked up.`);
      const reasons = failureReasons(sh.results);
      if (reasons.length) parts.push(`Shodan failures: ${reasons.join(', ')}.`);
    }
    if (stopped) parts.push('Stopped early.');
    const { tooLarge, overCap } = planned.skipped;
    if (tooLarge) parts.push(`${plural(tooLarge, 'block', 'blocks')} larger than ${rdnsPlan.LIMITS.maxBlockSize} addresses not expanded.`);
    if (overCap) parts.push(`${plural(overCap, 'block', 'blocks')} skipped at the ${rdnsPlan.LIMITS.maxLookups.toLocaleString()} lookup limit.`);
    return parts.join(' ');
  }

  // What the table and CSV show: plain match rows, or one row per
  // looked-up IP once reverse DNS or Shodan has run.
  function view() {
    const run_ = state.lookups;
    if (!run_) return { rows: state.rows, columns: COLUMNS };
    const lookups = [];
    const columns = [...COLUMNS, RDNS_COLUMNS[0]]; // the IP column
    if (run_.rdns) {
      lookups.push({ results: run_.rdns.results, fields: rdns.fields });
      columns.push(...RDNS_COLUMNS.slice(1));
    }
    if (run_.shodan) {
      lookups.push({ results: run_.shodan.results, fields: shodan.fields });
      columns.push(...SHODAN_COLUMNS, ...(run_.shodan.withKey ? SHODAN_API_COLUMNS : []));
    }
    return { rows: rdnsPlan.expand(state.rows, run_.planned, lookups), columns };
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

  // The Shodan-only toggle narrows both the table and the export; it only
  // counts once a Shodan lookup has run.
  function shodanOnly() {
    return Boolean(state.lookups && state.lookups.shodan) && $('shodan-only').checked;
  }

  function filtered() {
    const v = view();
    return shodanOnly() ? { ...v, rows: v.rows.filter(shodan.inShodan) } : v;
  }

  function renderResults() {
    const hideUnmatched = $('hide-unmatched').checked;
    const { rows: all, columns } = filtered();
    const rows = hideUnmatched ? all.filter((r) => r.inAws) : all;
    $('shodan-only-toggle').hidden = !(state.lookups && state.lookups.shodan);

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
    if (state.lookups && state.lookups.rdns) chips.push(...rdnsChips(rdnsPlan.count(state.lookups.rdns.results)));
    if (state.lookups && state.lookups.shodan) chips.push(...shodanChips(shodan.count(state.lookups.shodan.results)));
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

  // Addresses with open ports are always shown (zero is a finding too); the
  // rest only when present.
  function shodanChips(counts) {
    const { STATUS } = shodan;
    const chips = [chipEl(`Open ports on Shodan: ${counts[STATUS.OPEN_PORTS].toLocaleString()}`, 'total generic')];
    if (counts.withCves) chips.push(chipEl(`Known CVEs: ${counts.withCves.toLocaleString()}`, 'total generic'));
    for (const [key, label] of [[STATUS.NO_PORTS, 'No open ports'], [STATUS.NO_DATA, 'Not in Shodan'],
      [STATUS.FAILED, 'Shodan lookups failed']]) {
      if (counts[key]) chips.push(chipEl(`${label}: ${counts[key].toLocaleString()}`, 'total'));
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
    const { rows: viewRows, columns: viewColumns } = filtered();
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

  // ---- Shodan API key -------------------------------------------------
  // Kept in the page only, unless the viewer ticks Remember: then in this
  // browser's storage until they untick it or clear the box.

  const KEY_STORE = 'cloudterrainview-shodan-key';

  function initShodanKey() {
    let saved = null;
    try { saved = localStorage.getItem(KEY_STORE); } catch (_) { /* storage blocked */ }
    if (saved) {
      $('shodan-key').value = saved;
      $('shodan-remember').checked = true;
    }
    const sync = () => {
      const key = $('shodan-key').value.trim();
      try {
        if ($('shodan-remember').checked && key) localStorage.setItem(KEY_STORE, key);
        else localStorage.removeItem(KEY_STORE);
      } catch (_) { /* storage blocked */ }
    };
    $('shodan-remember').addEventListener('change', sync);
    $('shodan-key').addEventListener('change', sync);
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
  initShodanKey();
  $('run').addEventListener('click', run);
  $('rdns-stop').addEventListener('click', stopLookups);
  $('clear').addEventListener('click', () => {
    stopLookups();
    state.lookup = null;
    $('ip-input').value = '';
    $('parse-summary').hidden = true;
    $('results').hidden = true;
  });
  $('export').addEventListener('click', exportCsv);
  $('hide-unmatched').addEventListener('change', renderResults);
  $('shodan-only').addEventListener('change', renderResults);
  $('aws-file').addEventListener('change', (e) => e.target.files[0] && loadAwsFile(e.target.files[0]));
  $('ip-input').addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && (e.ctrlKey || e.metaKey) && !$('run').disabled) run();
  });
  fetchAwsData();
})(window.CTV);
