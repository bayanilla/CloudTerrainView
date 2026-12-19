// Matching a client's address space against every loaded cloud range list.
// Only the providers' public lists are read; nothing touches the client's
// hosts or accounts.
//
// Speed: cloud prefixes are CIDR blocks, so two of them are either nested
// or apart. A prefix overlaps the entry [s, e] exactly when it starts inside
// [s, e] (a run of the start-sorted list, found by binary search) or starts
// before s and contains s (at most one per prefix length, found by masking s
// to each length present and looking that network up). So one entry costs
// a few dozen map lookups whatever the size of the lists, instead of a scan
// of every prefix.
//
// Interface:
//   build(lists)                         -> index over range lists (see providers.js)
//   match(entries, index, { providers, groups }) -> rows
(function (root) {
  'use strict';

  const node = typeof module !== 'undefined' && module.exports;
  const ip = node ? require('./ip') : root.CTV.ip;
  const providers = node ? require('./providers') : root.CTV.providers;

  const BITS = { 4: 32, 6: 128 };

  function familyIndex() {
    return { prefixes: [], byLength: new Map() };
  }

  // lists: range lists from providers.js. Returns
  //   { lists: [{ cloud, provider, published, source, count }], 4: ..., 6: ... }
  function build(lists) {
    const index = { lists: [], 4: familyIndex(), 6: familyIndex() };
    for (const list of lists) {
      let count = 0;
      for (const p of list.prefixes) {
        const range = ip.parse(p.prefix);
        if (!range) continue;
        const bits = Number(p.prefix.split('/')[1] ?? BITS[range.family]);
        index[range.family].prefixes.push({
          ...range,
          bits,
          prefix: p.prefix,
          cloud: list.cloud,
          provider: list.provider,
          region: p.region,
          borderGroup: p.borderGroup || p.region,
          services: p.services,
          group: providers.groupOf(list.provider, p.region),
        });
        count++;
      }
      index.lists.push({ cloud: list.cloud, provider: list.provider, published: list.published, source: list.source, count });
    }
    for (const fam of [4, 6]) {
      const f = index[fam];
      f.prefixes.sort(ip.compare);
      f.starts = f.prefixes.map((p) => p.start);
      for (const p of f.prefixes) {
        if (!f.byLength.has(p.bits)) f.byLength.set(p.bits, new Map());
        const nets = f.byLength.get(p.bits);
        if (!nets.has(p.start)) nets.set(p.start, []);
        nets.get(p.start).push(p);
      }
      f.lengths = [...f.byLength.keys()].sort((a, b) => a - b);
    }
    return index;
  }

  // First index whose start is >= value.
  function lowerBound(starts, value) {
    let lo = 0;
    let hi = starts.length;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if (starts[mid] < value) lo = mid + 1;
      else hi = mid;
    }
    return lo;
  }

  // Every prefix overlapping [start, end], widest-first then by start.
  function overlapping(f, start, end, maxBits) {
    const found = [];
    for (const bits of f.lengths) {
      const host = BigInt(maxBits - bits);
      const net = (start >> host) << host;
      if (net === start) continue; // starts at s: picked up below
      for (const p of f.byLength.get(bits).get(net) || []) found.push(p);
    }
    for (let i = lowerBound(f.starts, start); i < f.prefixes.length && f.prefixes[i].start <= end; i++) {
      found.push(f.prefixes[i]);
    }
    return found;
  }

  function label(p) {
    return p.region ? (providers.regionName(p.provider, p.region) || p.region) : '';
  }

  // One row per (client entry, cloud prefix) overlap, plus one "No match"
  // row for each entry that hits nothing. opts.providers and opts.groups
  // are arrays of ids to include (all when left out). Display fields are
  // strings; range (the entry), inCloud and overlap (the part of the entry inside the prefix,
  // as a range) are for code.
  function match(entries, index, opts) {
    const wantProvider = opts && opts.providers ? new Set(opts.providers) : null;
    const wantGroup = opts && opts.groups ? new Set(opts.groups) : null;
    const rows = [];
    for (const entry of entries) {
      const f = index[entry.family];
      let hit = false;
      if (f && f.prefixes.length) {
        for (const p of overlapping(f, entry.start, entry.end, BITS[entry.family])) {
          if (wantProvider && !wantProvider.has(p.provider)) continue;
          if (wantGroup && !wantGroup.has(p.group)) continue;
          const rel = ip.relation(entry, p);
          if (!rel) continue;
          hit = true;
          rows.push({
            input: entry.input,
            addresses: ip.count(entry),
            range: { family: entry.family, start: entry.start, end: entry.end },
            inCloud: true,
            overlap: ip.overlap(entry, p),
            match: rel === 'inside' ? 'Inside cloud range' : 'Partly in cloud range',
            cloud: p.cloud,
            provider: p.provider,
            group: p.group,
            cloudPrefix: p.prefix,
            region: p.region,
            regionName: label(p),
            borderGroup: p.borderGroup,
            services: p.services.join(', '),
          });
        }
      }
      if (!hit) {
        rows.push({
          input: entry.input,
          addresses: ip.count(entry),
          range: { family: entry.family, start: entry.start, end: entry.end },
          inCloud: false,
          overlap: null,
          match: 'No match',
          cloud: '',
          provider: '',
          group: '',
          cloudPrefix: '',
          region: '',
          regionName: '',
          borderGroup: '',
          services: '',
        });
      }
    }
    return rows;
  }

  const api = { build, match };
  if (node) module.exports = api;
  else (root.CTV = root.CTV || {}).ranges = api;
})(this);
