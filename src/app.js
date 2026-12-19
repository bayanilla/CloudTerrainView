// Page wiring: loads the bundled cloud range lists (and any the viewer
// loads), reads the paste box, runs the opt-in Shodan and reverse DNS
// lookups, shows results and the exposure summary, and exports CSV. All the
// logic lives in the other modules; this file only moves data between them
// and the DOM.
(function (CTV) {
  'use strict';

  const { input, providers, ranges, csv, rdns, rdnsPlan, shodan, exposure, gov, kev } = CTV;
  const $ = (id) => document.getElementById(id);

  // How many table rows to draw at once; the rest wait behind "Show more".
  // The export always has every row.
  const PAGE = 500;
  // Range lists older than this get a reminder to refresh them.
  const STALE_DAYS = 30;

  // Every column the CSV can have, in order. Which ones are used depends on
  // the lookups that ran.
  const BASE_EXPORT = [
    { key: 'input', label: 'Your entry' },
    { key: 'addresses', label: 'Addresses' },
    { key: 'match', label: 'Match' },
    { key: 'cloud', label: 'Cloud' },
    { key: 'cloudPrefix', label: 'Cloud prefix' },
    { key: 'regionName', label: 'Region' },
    { key: 'region', label: 'Region code' },
    { key: 'borderGroup', label: 'Border group' },
    { key: 'services', label: 'Cloud services' },
  ];
  const IP_EXPORT = [{ key: 'ip', label: 'IP' }];
  const RDNS_EXPORT = [{ key: 'ptr', label: 'PTR hostname' }, { key: 'hostType', label: 'Hostname type' }];
  const SHODAN_EXPORT = [
    { key: 'exposure', label: 'Exposure' },
    { key: 'riskyServices', label: 'Findings' },
    { key: 'misconfigs', label: 'Misconfigurations' },
    { key: 'kevCves', label: 'Known exploited CVEs (CISA KEV)' },
    { key: 'kevRansomware', label: 'KEV: used by ransomware' },
    { key: 'shodan', label: 'Shodan' },
    { key: 'ports', label: 'Open ports' },
    { key: 'cves', label: 'Known CVEs' },
    { key: 'shodanTags', label: 'Shodan tags' },
    { key: 'shodanHostnames', label: 'Shodan hostnames' },
  ];
  const SHODAN_API_EXPORT = [{ key: 'shodanOrg', label: 'Shodan org' }, { key: 'shodanLastSeen', label: 'Shodan last seen' }];
  const GOV_EXPORT = [{ key: 'govHostnames', label: 'Government hostnames' }];

  // lists: Map cloud label -> { list, origin } where origin is 'bundled' or a file name.
  // index: ranges.build() over every list.
  // lookups: finished lookup run { planned, rdns, shodan, stopped }, or null;
  //   rdns is { results, resolver } and shodan is { results, withKey }, each null if
  //   that lookup was off.
  // lookup: AbortController of the run in progress, or null.
  // shown: how many table rows are drawn.
  // kev: CISA KEV catalog { version, released, byCve, origin }, or null.
  const state = { lists: new Map(), index: null, kev: null, rows: [], lookups: null, lookup: null, shown: PAGE };

  // ---- Range lists ----------------------------------------------------

  function useLists() {
    state.index = ranges.build([...state.lists.values()].map((x) => x.list));
    renderListTable();
    $('run').disabled = state.index.lists.length === 0;
  }

  function loadBundled() {
    if (CTV.bundledKev) state.kev = { ...kev.expand(CTV.bundledKev), origin: 'bundled' };
    const bundled = CTV.bundled && Array.isArray(CTV.bundled.lists) ? CTV.bundled.lists : [];
    for (const c of bundled) state.lists.set(c.cloud, { list: providers.expand(c), origin: 'bundled' });
    useLists();
    if (!bundled.length) {
      showListStatus('No bundled range lists found (data/ranges.js is missing). Load one or more saved lists below.', 'error');
    }
  }

  function loadListFiles(files) {
    let pending = files.length;
    const errors = [];
    for (const file of files) {
      const reader = new FileReader();
      reader.onload = () => {
        try {
          const json = JSON.parse(reader.result);
          if (json && Array.isArray(json.vulnerabilities)) {
            state.kev = { ...kev.parse(json), origin: file.name };
          } else {
            const list = providers.detect(json, file.name);
            state.lists.set(list.cloud, { list, origin: file.name });
          }
        } catch (err) {
          errors.push(`${file.name}: ${err.message}`);
        }
        if (--pending === 0) {
          useLists();
          if (errors.length) showListStatus(errors.join(' '), 'error');
          if (state.lookups) renderResults();
          else if (state.rows.length) run();
        }
      };
      reader.readAsText(file);
    }
  }

  function showListStatus(text, kind) {
    $('lists-status').textContent = text;
    $('lists-status').className = 'status ' + kind;
    $('lists-status').hidden = false;
  }

  function ageInDays(published) {
    const m = /^(\d{4}-\d{2}-\d{2})/.exec(published || '');
    if (!m) return null;
    return Math.floor((Date.now() - Date.parse(m[1] + 'T00:00:00Z')) / 86400000);
  }

  function renderListTable() {
    const body = $('lists-body');
    const stale = [];
    body.replaceChildren(...state.index.lists.map((l) => {
      const tr = document.createElement('tr');
      const origin = state.lists.get(l.cloud).origin;
      const age = ageInDays(l.published);
      if (age !== null && age > STALE_DAYS) stale.push(`${l.cloud} (${age} days)`);
      tr.append(cellEl('td', l.cloud), cellEl('td', l.count.toLocaleString()), cellEl('td', l.published),
        cellEl('td', origin === 'bundled' ? 'Bundled with the page' : origin));
      return tr;
    }));
    if (state.kev) {
      const tr = document.createElement('tr');
      const age = ageInDays(state.kev.released);
      if (age !== null && age > STALE_DAYS) stale.push(`CISA KEV (${age} days)`);
      tr.append(cellEl('td', 'CISA KEV'), cellEl('td', `${state.kev.byCve.size.toLocaleString()} CVEs`), cellEl('td', state.kev.released),
        cellEl('td', state.kev.origin === 'bundled' ? 'Bundled with the page' : state.kev.origin));
      body.append(tr);
    }
    const missing = providers.PROVIDERS.filter((p) => !state.index.lists.some((l) => l.provider === p.id)).map((p) => p.label);
    const notes = [];
    if (stale.length) notes.push(`Older than ${STALE_DAYS} days: ${stale.join(', ')}. Load a fresh copy below, or update the bundled lists (see the README).`);
    if (!state.kev) notes.push('CISA KEV catalog not loaded: known exploited CVEs will not be flagged.');
    if (missing.length) notes.push(`Not loaded: ${missing.join(', ')}. Addresses in those clouds show as No match until you load their list.`);
    if (notes.length) showListStatus(notes.join(' '), 'warn');
    else $('lists-status').hidden = true;
  }

  // ---- Filters ---------------------------------------------------------

  function renderChoices(boxId, items) {
    const box = $(boxId);
    for (const item of items) {
      const label = document.createElement('label');
      const el = document.createElement('input');
      el.type = 'checkbox';
      el.value = item.id;
      el.checked = true;
      label.append(el, ' ' + item.label);
      box.append(label);
    }
  }

  function checked(boxId) {
    return [...$(boxId).querySelectorAll('input:checked')].map((el) => el.value);
  }

  function renderResolverOptions() {
    $('rdns-resolver').replaceChildren(...rdns.RESOLVERS.map((r) => {
      const option = document.createElement('option');
      option.value = r.id;
      option.textContent = r.label;
      return option;
    }));
  }

  // ---- Run ------------------------------------------------------------

  function run() {
    stopLookups();
    state.lookup = null; // let any lookup still finishing know it was replaced
    state.lookups = null;
    state.shown = PAGE;
    $('rdns-progress').hidden = true;
    const parsed = input.parse($('ip-input').value);
    renderParseSummary(parsed);
    if (!parsed.entries.length) {
      $('results').hidden = true;
      state.rows = [];
      return;
    }
    state.rows = ranges.match(parsed.entries, state.index, {
      providers: checked('provider-options'), groups: checked('region-options'),
    });
    renderResults();
    const wantRdns = $('rdns-enable').checked;
    const wantShodan = $('shodan-enable').checked;
    if (wantRdns || wantShodan) runLookups(wantRdns, wantShodan);
  }

  // ---- Shodan and reverse DNS (opt-in) -------------------------------
  // Both look up the same planned addresses, side by side, and one Stop
  // button ends both.

  async function runLookups(wantRdns, wantShodan) {
    const planned = rdnsPlan.plan(state.rows, rdnsPlan.LIMITS, $('lookup-scope').value);
    const resolver = $('rdns-resolver').value;
    const apiKey = $('shodan-key').value.trim();
    const controller = new AbortController();
    state.lookup = controller;
    const total = planned.ips.length;
    const done = { rdns: 0, shodan: 0 };
    const progress = () => {
      const parts = [];
      if (wantShodan) parts.push(`Shodan: ${done.shodan.toLocaleString()} / ${total.toLocaleString()}`);
      if (wantRdns) parts.push(`Reverse DNS: ${done.rdns.toLocaleString()} / ${total.toLocaleString()}`);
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
    if (sh) {
      parts.push(`${sh.withKey ? 'Shodan API (your key)' : 'Shodan InternetDB'}: ${sh.results.size.toLocaleString()} of ${total} looked up.`);
      const reasons = failureReasons(sh.results);
      if (reasons.length) parts.push(`Shodan failures: ${reasons.join(', ')}.`);
    }
    if (r) {
      const name = rdns.RESOLVERS.find((x) => x.id === r.resolver).label;
      parts.push(`Reverse DNS via ${name}: ${r.results.size.toLocaleString()} of ${total} looked up.`);
      const reasons = failureReasons(r.results);
      if (reasons.length) parts.push(`Reverse DNS failures: ${reasons.join(', ')}.`);
    }
    if (stopped) parts.push('Stopped early.');
    const { tooLarge, overCap } = planned.skipped;
    if (tooLarge) parts.push(`${plural(tooLarge, 'block', 'blocks')} larger than ${rdnsPlan.LIMITS.maxBlockSize} addresses not expanded.`);
    if (overCap) parts.push(`${plural(overCap, 'block', 'blocks')} skipped at the ${rdnsPlan.LIMITS.maxLookups.toLocaleString()} lookup limit.`);
    return parts.join(' ');
  }

  // ---- What the table and CSV show ----------------------------------

  // Plain match rows, or one row per looked-up IP once a lookup has run,
  // with the export columns that apply.
  function view() {
    const run_ = state.lookups;
    if (!run_) return { rows: state.rows, columns: BASE_EXPORT };
    const lookups = [];
    const columns = [...BASE_EXPORT, ...IP_EXPORT];
    if (run_.rdns) {
      lookups.push({ results: run_.rdns.results, fields: rdns.fields });
      columns.push(...RDNS_EXPORT);
    }
    if (run_.shodan) {
      lookups.push({ results: run_.shodan.results, fields: (r, reason) => exposure.fields(r, reason, state.kev) });
      lookups.push({ results: run_.shodan.results, fields: shodan.fields });
      columns.push(...SHODAN_EXPORT, ...(run_.shodan.withKey ? SHODAN_API_EXPORT : []));
    }
    const suffixes = gov.suffixes($('gov-suffixes').value);
    const rows = rdnsPlan.expand(state.rows, run_.planned, lookups)
      .map((r) => ({ ...r, govHostnames: gov.names(r, suffixes).join(' ') }));
    columns.push(...GOV_EXPORT);
    return { rows, columns };
  }

  const SERIOUS = new Set([exposure.LEVELS.CRITICAL, exposure.LEVELS.HIGH]);

  // The toggles under the totals narrow the table and the export alike.
  // Toggles about lookups only count once that lookup has run.
  function filtered(v = view()) {
    const ran = state.lookups || {};
    const tests = [];
    if ((ran.rdns || ran.shodan) && $('found-only').checked) tests.push(exposure.hasFinding);
    if ($('hide-unmatched').checked) tests.push((r) => r.inCloud);
    if (ran.shodan && $('shodan-only').checked) tests.push(shodan.inShodan);
    if (ran.shodan && $('serious-only').checked) tests.push((r) => SERIOUS.has(r.exposure));
    if (ran.shodan && $('kev-only').checked) tests.push((r) => Boolean(r.kevCves));
    if ((ran.rdns || ran.shodan) && $('gov-only').checked) tests.push((r) => Boolean(r.govHostnames));
    return tests.length ? { ...v, rows: v.rows.filter((r) => tests.every((t) => t(r))) } : v;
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
      summary.textContent = `${items.length.toLocaleString()} ${label}`;
      const list = document.createElement('p');
      list.className = 'mono';
      list.textContent = items.slice(0, 2000).join('  ') + (items.length > 2000 ? '  …' : '');
      details.append(summary, list);
      box.append(details);
    }
  }

  // ---- Results table ----------------------------------------------------
  // The screen packs several export columns into each cell, a main line and
  // smaller lines under it, so the table fits the page instead of
  // scrolling sideways. The CSV keeps one column per field.

  function displayColumns() {
    const ran = state.lookups || {};
    const cols = [
      { label: 'Address', cell: addressCell },
      { label: 'Cloud', cell: cloudCell },
      { label: 'Region and services', cell: regionCell },
    ];
    if (ran.rdns || ran.shodan) cols.push({ label: 'Hostnames', cell: hostCell });
    if (ran.shodan) cols.push({ label: 'Exposure', cell: exposureCell });
    return cols;
  }

  function addressCell(r) {
    const subs = [];
    if (r.ip && r.ip !== r.input) subs.push(`in ${r.input}`);
    if (!r.ip && r.addresses !== 1) subs.push(`${r.addresses.toLocaleString()} addresses`);
    return { main: r.ip || r.input, mono: true, subs };
  }

  function cloudCell(r) {
    if (!r.inCloud) return { main: 'No match', subs: [] };
    return {
      main: r.cloud,
      subs: [{ text: r.cloudPrefix, mono: true, cls: 'nowrap' }, r.match === 'Partly in cloud range' ? 'Partly in this range' : ''],
    };
  }

  function regionCell(r) {
    if (!r.inCloud) return { main: '', subs: [] };
    const subs = [];
    if (r.regionName && r.regionName !== r.region) subs.push(r.regionName);
    if (r.borderGroup && r.borderGroup !== r.region) subs.push(`Border group ${r.borderGroup}`);
    if (r.services) subs.push(r.services);
    return { main: r.region, mono: true, nowrap: true, subs };
  }

  function hostCell(r) {
    const subs = [];
    if (state.lookups.rdns) subs.push(r.hostType);
    if (r.shodanHostnames && r.shodanHostnames !== r.ptr) subs.push({ text: `Shodan: ${r.shodanHostnames}`, mono: true });
    if (r.govHostnames) subs.push({ text: `Government: ${r.govHostnames}`, cls: 'gov' });
    return { main: r.ptr || '', mono: true, subs };
  }

  function exposureCell(r) {
    const subs = [];
    if (r.riskyServices) subs.push(r.riskyServices);
    if (r.ports) subs.push({ text: `Ports ${r.ports}`, mono: true });
    if (r.cves) {
      const list = r.cves.split(' ');
      subs.push({ text: `${plural(list.length, 'CVE', 'CVEs')}: ${list.slice(0, 4).join(' ')}${list.length > 4 ? ' …' : ''}`, mono: true, title: r.cves });
    }
    if (r.shodanTags) subs.push(`Tags: ${r.shodanTags}`);
    if (r.shodanOrg) subs.push(r.shodanOrg);
    if (r.shodanLastSeen) subs.push(`Last seen ${r.shodanLastSeen}`);
    const main = r.exposure || r.shodan;
    const isLevel = exposure.ORDER.includes(r.exposure);
    return { main, subs, badge: isLevel ? levelClass(r.exposure) : '' };
  }

  function levelClass(level) {
    return 'level-' + String(level).toLowerCase().replace(/\s+/g, '-');
  }

  function renderCell(col, row) {
    const td = document.createElement('td');
    const c = col.cell(row);
    const main = document.createElement('div');
    main.className = 'main' + (c.mono ? ' mono' : '') + (c.nowrap ? ' nowrap' : '') + (c.badge ? ' badge ' + c.badge : '');
    main.textContent = c.main === undefined || c.main === null ? '' : String(c.main);
    td.append(main);
    for (const s of c.subs) {
      if (!s) continue;
      const sub = document.createElement('div');
      const spec = typeof s === 'string' ? { text: s } : s;
      sub.className = 'sub' + (spec.mono ? ' mono' : '') + (spec.cls ? ' ' + spec.cls : '');
      sub.textContent = spec.text;
      if (spec.title) sub.title = spec.title;
      td.append(sub);
    }
    return td;
  }

  function renderResults() {
    const v = view();
    const { rows } = filtered(v);
    const ran = state.lookups || {};
    $('shodan-only-toggle').hidden = !ran.shodan;
    $('serious-only-toggle').hidden = !ran.shodan;
    $('kev-only-toggle').hidden = !ran.shodan;
    $('found-only-toggle').hidden = !(ran.rdns || ran.shodan);
    const empty = (ran.rdns || ran.shodan) ? v.rows.filter((r) => !exposure.hasFinding(r)).length : 0;
    $('hidden-note').hidden = !(empty && $('found-only').checked);
    $('hidden-note').textContent = empty
      ? `Showing addresses where something was found. ${plural(empty, 'address', 'addresses')} with nothing in Shodan or reverse DNS ${empty === 1 ? 'is' : 'are'} hidden; untick "Only addresses with something found" to see ${empty === 1 ? 'it' : 'them'}.`
      : '';
    $('gov-only-toggle').hidden = !(ran.rdns || ran.shodan);

    const columns = displayColumns();
    $('results-head-row').replaceChildren(...columns.map((c) => cellEl('th', c.label)));

    const generic = new Set([rdns.TYPES.GENERIC_EC2, rdns.TYPES.GENERIC_GCE]);
    const frag = document.createDocumentFragment();
    for (const row of rows.slice(0, state.shown)) {
      const tr = document.createElement('tr');
      const cls = [];
      if (!row.inCloud) cls.push('unmatched');
      if (generic.has(row.hostType)) cls.push('generic');
      if (row.govHostnames) cls.push('gov');
      if (SERIOUS.has(row.exposure)) cls.push('serious');
      if (row.kevCves) cls.push('kev');
      tr.className = cls.join(' ');
      tr.append(...columns.map((c) => renderCell(c, row)));
      frag.append(tr);
    }
    $('results-body').replaceChildren(frag);

    const more = rows.length - Math.min(rows.length, state.shown);
    $('more-rows').hidden = more === 0;
    $('more-rows-text').textContent = more
      ? `Showing ${Math.min(rows.length, state.shown).toLocaleString()} of ${rows.length.toLocaleString()} rows. The export has all of them.`
      : '';

    renderTotals(v);
    renderExposure(v);
    $('results').hidden = false;
  }

  function renderTotals(v) {
    const entries = new Set(state.rows.map((r) => r.input));
    const matched = new Set(state.rows.filter((r) => r.inCloud).map((r) => r.input));
    const byCloud = new Map();
    const byGroup = new Map();
    for (const r of state.rows) {
      if (!r.inCloud) continue;
      if (!byCloud.has(r.cloud)) byCloud.set(r.cloud, new Set());
      byCloud.get(r.cloud).add(r.input);
    }
    for (const r of state.rows) {
      if (!r.inCloud) continue;
      if (!byGroup.has(r.group)) byGroup.set(r.group, new Set());
      byGroup.get(r.group).add(r.input);
    }

    const chips = [chipEl(`${matched.size.toLocaleString()} of ${plural(entries.size, 'entry', 'entries')} in cloud ranges`, 'total main')];
    for (const [name, set] of [...byCloud].sort()) chips.push(chipEl(`${name}: ${set.size.toLocaleString()}`, 'total'));
    for (const g of providers.GROUPS) {
      if (byGroup.has(g.id)) chips.push(chipEl(`${g.label}: ${byGroup.get(g.id).size.toLocaleString()}`, g.id === 'usgov' ? 'total generic' : 'total'));
    }
    const ran = state.lookups || {};
    if (ran.rdns) chips.push(...rdnsChips(rdnsPlan.count(ran.rdns.results)));
    if (ran.rdns || ran.shodan) {
      const suffixes = gov.suffixes($('gov-suffixes').value);
      const govIps = new Set(v.rows.filter((r) => r.govHostnames).map((r) => r.ip));
      chips.push(chipEl(`Government hostnames (${suffixes.join(' ') || 'none set'}): ${govIps.size.toLocaleString()}`, 'total generic'));
    }
    $('totals').replaceChildren(...chips);
  }

  // The generic VM count is always shown (zero is a finding too); the
  // other hostname types only when present.
  function rdnsChips(counts) {
    const { TYPES } = rdns;
    const genericCount = (counts[TYPES.GENERIC_EC2] || 0) + (counts[TYPES.GENERIC_GCE] || 0);
    const chips = [chipEl(`Generic cloud VM hostnames: ${genericCount.toLocaleString()}`, 'total generic')];
    for (const [type, label] of [[TYPES.CUSTOM, 'Custom hostnames'], [TYPES.PROVIDER, 'Cloud provider hostnames'],
      [TYPES.NO_PTR, 'No PTR'], [TYPES.FAILED, 'Reverse DNS failed']]) {
      if (counts[type]) chips.push(chipEl(`${label}: ${counts[type].toLocaleString()}`, 'total'));
    }
    return chips;
  }

  // ---- Exposure summary ---------------------------------------------------

  function renderExposure(v = view()) {
    const ran = state.lookups || {};
    const box = $('exposure');
    if (!ran.shodan) { box.hidden = true; return; }
    const rows = v.rows;
    const byIp = new Map();
    for (const r of rows) if (r.ip && !byIp.has(r.ip)) byIp.set(r.ip, r);
    const summary = exposure.summarize(ran.shodan.results, (ipText) => {
      const r = byIp.get(ipText) || {};
      const govCloud = r.group === 'usgov';
      return {
        where: r.inCloud ? `${r.cloud} ${r.region}` : 'Not in a cloud range',
        ptr: r.ptr || '',
        govHostnames: r.govHostnames || '',
        govCloud,
        priority: govCloud || Boolean(r.govHostnames),
      };
    }, state.kev);

    const counts = ran.shodan.results.size;
    const levelChips = [chipEl(`Known exploited (CISA KEV): ${plural(summary.kevHosts, 'host', 'hosts')}`,
      summary.kevHosts ? 'total level-critical' : 'total')];
    levelChips.push(...exposure.ORDER.slice(0, 3).map((l) => chipEl(`${l}: ${summary.levels[l].toLocaleString()}`, `total ${levelClass(l)}`)));
    const withCves = [...ran.shodan.results.values()].filter((r) => r.vulns && r.vulns.length).length;
    levelChips.push(chipEl(`Hosts with known CVEs: ${withCves.toLocaleString()}`, 'total'));
    levelChips.push(chipEl(`Looked up: ${counts.toLocaleString()}`, 'total'));
    $('exposure-levels').replaceChildren(...levelChips);

    const govExposed = summary.hosts.filter((h) => h.priority).length;
    levelChips.push(chipEl(`Government hosts exposed (GovCloud, ${gov.suffixes($('gov-suffixes').value).join(' ')}): ${govExposed.toLocaleString()}`,
      govExposed ? 'total generic' : 'total'));
    $('exposure-misconfigs').replaceChildren(...(summary.misconfigs.length
      ? summary.misconfigs.map((m) => chipEl(`${m.name}: ${plural(m.hosts, 'host', 'hosts')}`, `total ${levelClass(m.level)}`))
      : [chipEl(ran.shodan.withKey ? 'None seen' : 'Needs a Shodan API key: InternetDB has no page titles or banners', 'total')]));
    $('exposure-services').replaceChildren(...(summary.services.length
      ? summary.services.map((s) => chipEl(`${s.name} (${s.port}): ${plural(s.hosts, 'host', 'hosts')}`, `total ${levelClass(s.level)}`))
      : [chipEl('No risky services seen', 'total')]));

    const top = summary.hosts.slice(0, Number($('exposure-top').dataset.limit || 10));
    $('exposure-body').replaceChildren(...top.map((h) => {
      const tr = document.createElement('tr');
      tr.className = [h.priority ? 'gov' : '', h.kev.length ? 'kev' : ''].join(' ').trim();
      tr.append(
        renderCell({ cell: () => ({ main: h.ip, mono: true, subs: [h.ptr && { text: h.ptr, mono: true }, h.govHostnames && { text: `Government: ${h.govHostnames}`, cls: 'gov' }] }) }, h),
        renderCell({ cell: () => ({ main: h.level, badge: levelClass(h.level), subs: [] }) }, h),
        renderCell({ cell: () => ({ main: h.describe || '', subs: [{ text: `Ports ${h.ports.join(' ')}`, mono: true }] }) }, h),
        cellEl('td', h.cves ? h.cves.toLocaleString() : ''),
        renderCell({ cell: () => ({ main: h.where, subs: [h.govCloud && { text: 'Government cloud', cls: 'gov' }] }) }, h),
      );
      return tr;
    }));
    $('exposure-empty').hidden = top.length > 0;
    $('exposure-table').hidden = top.length === 0;
    $('exposure-top').hidden = summary.hosts.length <= top.length;
    $('exposure-top').textContent = `Show all ${summary.hosts.length.toLocaleString()} hosts`;
    box.hidden = false;
  }

  function chipEl(text, className) {
    const span = document.createElement('span');
    span.className = className;
    span.textContent = text;
    return span;
  }

  // ---- Export ---------------------------------------------------------

  function exportCsv() {
    const dates = new Map(state.index.lists.map((l) => [l.cloud, l.published]));
    const { rows: viewRows, columns: viewColumns } = filtered();
    const rows = viewRows.map((r) => ({ ...r, listDate: r.cloud ? dates.get(r.cloud) || '' : '' }));
    const columns = [...viewColumns, { key: 'listDate', label: 'Range list published' }];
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

  const GOV_KEY = 'cloudterrainview-gov-suffixes';

  function initGovSuffixes() {
    let saved = null;
    try { saved = localStorage.getItem(GOV_KEY); } catch (_) { /* storage blocked */ }
    $('gov-suffixes').value = saved || gov.DEFAULT_SUFFIXES;
    $('gov-suffixes').addEventListener('change', () => {
      try { localStorage.setItem(GOV_KEY, $('gov-suffixes').value); } catch (_) { /* storage blocked */ }
      if (state.rows.length) renderResults();
    });
  }

  initTheme();
  renderChoices('provider-options', providers.PROVIDERS);
  renderChoices('region-options', providers.GROUPS);
  renderResolverOptions();
  initShodanKey();
  initGovSuffixes();
  $('run').addEventListener('click', run);
  $('rdns-stop').addEventListener('click', stopLookups);
  $('clear').addEventListener('click', () => {
    stopLookups();
    state.lookup = null;
    state.rows = [];
    $('ip-input').value = '';
    $('parse-summary').hidden = true;
    $('results').hidden = true;
  });
  $('export').addEventListener('click', exportCsv);
  for (const id of ['found-only', 'hide-unmatched', 'shodan-only', 'serious-only', 'kev-only', 'gov-only']) {
    $(id).addEventListener('change', () => { state.shown = PAGE; renderResults(); });
  }
  $('show-more').addEventListener('click', () => { state.shown += PAGE * 4; renderResults(); });
  $('show-all').addEventListener('click', () => { state.shown = Infinity; renderResults(); });
  $('exposure-top').addEventListener('click', () => { $('exposure-top').dataset.limit = 'Infinity'; renderExposure(); });
  $('list-files').addEventListener('change', (e) => e.target.files.length && loadListFiles([...e.target.files]));
  $('ip-input').addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && (e.ctrlKey || e.metaKey) && !$('run').disabled) run();
  });
  loadBundled();
})(window.CTV);
