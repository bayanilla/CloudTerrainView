// AWS published IP ranges (https://ip-ranges.amazonaws.com/ip-ranges.json),
// narrowed to US East, US West and GovCloud, and matched against the
// client's address space. Only AWS's public list is read; nothing touches
// the client's hosts or accounts.
(function (root) {
  'use strict';

  const ipv4 = typeof module !== 'undefined' && module.exports ? require('./ipv4') : root.CTV.ipv4;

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
  // AWS lists the same prefix once per service (AMAZON, EC2, ...), so those
  // rows are merged into one prefix carrying every service name.
  function load(json) {
    if (!json || !Array.isArray(json.prefixes)) {
      throw new Error('This does not look like AWS ip-ranges.json (no "prefixes" list).');
    }
    const byKey = new Map();
    for (const p of json.prefixes) {
      const group = groupOf(p.region || '');
      if (!group) continue;
      const range = ipv4.parseCidr(p.ip_prefix || '');
      if (!range) continue;
      const key = p.ip_prefix + '|' + p.region + '|' + p.network_border_group;
      let entry = byKey.get(key);
      if (!entry) {
        entry = {
          prefix: p.ip_prefix,
          region: p.region,
          borderGroup: p.network_border_group || p.region,
          group,
          services: new Set(),
          start: range.start,
          end: range.end,
        };
        byKey.set(key, entry);
      }
      entry.services.add(p.service);
    }
    const prefixes = [...byKey.values()].map((e) => ({ ...e, services: describeServices(e.services) }));
    prefixes.sort((a, b) => a.start - b.start || b.end - a.end);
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
  // "no match" row for each client entry that hits nothing.
  function match(entries, data, groups) {
    const wanted = new Set(groups);
    const prefixes = data.prefixes.filter((p) => wanted.has(p.group));
    const rows = [];
    for (const entry of entries) {
      let hit = false;
      for (const p of prefixes) {
        if (p.start > entry.end) break; // sorted by start, nothing further can overlap
        const rel = ipv4.relation(entry, p);
        if (!rel) continue;
        hit = true;
        rows.push({
          input: entry.input,
          addresses: ipv4.size(entry),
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
          addresses: ipv4.size(entry),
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
