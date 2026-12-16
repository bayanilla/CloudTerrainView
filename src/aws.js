// AWS published IP ranges (https://ip-ranges.amazonaws.com/ip-ranges.json),
// narrowed to US East, US West and GovCloud, and matched against the
// client's address space. Only AWS's public list is read; nothing touches
// the client's hosts or accounts.
(function (root) {
  'use strict';

  const ip = typeof module !== 'undefined' && module.exports ? require('./ip') : root.CTV.ip;

  const SOURCE_URL = 'https://ip-ranges.amazonaws.com/ip-ranges.json';

  // Region groups the UI can switch on and off. Order sets display order.
  const GROUPS = [
    { id: 'east', label: 'US East', prefix: 'us-east-' },
    { id: 'west', label: 'US West', prefix: 'us-west-' },
    { id: 'gov', label: 'GovCloud', prefix: 'us-gov-' },
  ];

  const REGION_NAMES = {
    'us-east-1': 'US East (N. Virginia)',
    'us-east-2': 'US East (Ohio)',
    'us-west-1': 'US West (N. California)',
    'us-west-2': 'US West (Oregon)',
    'us-gov-east-1': 'GovCloud (US-East)',
    'us-gov-west-1': 'GovCloud (US-West)',
  };

  function groupOf(region) {
    const g = GROUPS.find((group) => region.startsWith(group.prefix));
    return g ? g.id : null;
  }

  function regionName(region) {
    return REGION_NAMES[region] || region;
  }

  // Raw ip-ranges.json -> { createDate, syncToken, prefixes }.
  // IPv4 rows ("prefixes", key ip_prefix) and IPv6 rows ("ipv6_prefixes",
  // key ipv6_prefix) are read the same way. AWS lists the same prefix once
  // per service (AMAZON, EC2, ...), so those rows are merged into one prefix
  // carrying every service name.
  function load(json) {
    if (!json || !Array.isArray(json.prefixes)) {
      throw new Error('This does not look like AWS ip-ranges.json (no "prefixes" list).');
    }
    const rows = [
      ...json.prefixes.map((p) => [p.ip_prefix, p]),
      ...(Array.isArray(json.ipv6_prefixes) ? json.ipv6_prefixes : []).map((p) => [p.ipv6_prefix, p]),
    ];
    const byKey = new Map();
    for (const [cidr, p] of rows) {
      const group = groupOf(p.region || '');
      if (!group) continue;
      const range = ip.parse(cidr || '');
      if (!range) continue;
      const key = cidr + '|' + p.region + '|' + p.network_border_group;
      let entry = byKey.get(key);
      if (!entry) {
        entry = {
          prefix: cidr,
          region: p.region,
          borderGroup: p.network_border_group || p.region,
          group,
          services: new Set(),
          ...range,
        };
        byKey.set(key, entry);
      }
      entry.services.add(p.service);
    }
    const prefixes = [...byKey.values()].map((e) => ({ ...e, services: describeServices(e.services) }));
    prefixes.sort(ip.compare);
    return { createDate: json.createDate || '', syncToken: json.syncToken || '', prefixes };
  }

  // "AMAZON" is the umbrella every prefix belongs to; list it only when it
  // is the sole service, so specific ones like EC2 stand out.
  function describeServices(set) {
    const list = [...set].sort();
    const specific = list.filter((s) => s !== 'AMAZON');
    return specific.length ? specific : list;
  }

  // Match parsed client entries against loaded AWS data.
  // groups: array of group ids to include, e.g. ['east', 'west', 'gov'].
  // Returns one row per (client entry, AWS prefix) overlap, plus one
  // "no match" row for each client entry that hits nothing. Display fields
  // are strings; `inAws` and `overlap` (the part of the entry inside the
  // prefix, as a range) are for code, not for display.
  function match(entries, data, groups) {
    const wanted = new Set(groups);
    const byFamily = { 4: [], 6: [] };
    for (const p of data.prefixes) if (wanted.has(p.group)) byFamily[p.family].push(p);
    const rows = [];
    for (const entry of entries) {
      let hit = false;
      for (const p of byFamily[entry.family]) {
        if (p.start > entry.end) break; // sorted by start, nothing further can overlap
        const rel = ip.relation(entry, p);
        if (!rel) continue;
        hit = true;
        rows.push({
          input: entry.input,
          addresses: ip.count(entry),
          inAws: true,
          overlap: ip.overlap(entry, p),
          match: rel === 'inside' ? 'Inside AWS range' : 'Partly in AWS range',
          awsPrefix: p.prefix,
          region: p.region,
          regionName: regionName(p.region),
          borderGroup: p.borderGroup,
          services: p.services.join(', '),
        });
      }
      if (!hit) {
        rows.push({
          input: entry.input,
          addresses: ip.count(entry),
          inAws: false,
          overlap: null,
          match: 'No match',
          awsPrefix: '',
          region: '',
          regionName: '',
          borderGroup: '',
          services: '',
        });
      }
    }
    return rows;
  }

  const api = { SOURCE_URL, GROUPS, load, match, regionName };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else (root.CTV = root.CTV || {}).aws = api;
})(this);
