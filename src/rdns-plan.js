// Which addresses to look up (reverse DNS, Shodan) for a set of cloud match rows, and how
// the answers fold back into flat, spreadsheet-friendly rows.
//
// Only the part of an entry that sits inside the matched cloud prefix is
// looked up; rows outside the clouds never are. Blocks of more than 256 addresses
// (a /24, or a /120 in IPv6) are not expanded, and a block that would push
// the run past the lookup limit is skipped while smaller ones after it still
// fit. Every row that is skipped says why, so nothing goes missing silently.
//
// Interface:
//   plan(rows, limits?, scope?)    -> { ips, perRow, skipped: { tooLarge, overCap } }
//   expand(rows, planned, lookups) -> rows with ip and each lookup's columns added
//   count(results)                 -> { [type]: n }
(function (root) {
  'use strict';

  const ip = typeof module !== 'undefined' && module.exports ? require('./ip') : root.CTV.ip;

  const LIMITS = { maxLookups: 4096, maxBlockSize: 256 };

  const NOT_LOOKED_UP = {
    tooLarge: (limits) => `Not looked up: more than ${limits.maxBlockSize} addresses`,
    overCap: (limits) => `Not looked up: over the ${limits.maxLookups.toLocaleString('en-US')} lookup limit`,
    stopped: () => 'Not looked up: stopped',
  };

  // perRow[i] is, for rows[i]: null (not looked up because it has no cloud
  // match and scope is 'cloud'), an array of its IPs, or the reason it was
  // not looked up. scope 'all' looks up every entry, cloud match or not.
  function plan(rows, limits = LIMITS, scope = 'cloud') {
    const ips = [];
    const seen = new Set();
    const perRow = [];
    const skipped = { tooLarge: 0, overCap: 0 };

    for (const row of rows) {
      const range = row.inCloud ? row.overlap : (scope === 'all' ? row.range : null);
      if (!range) { perRow.push(null); continue; }
      const list = ip.addresses(range, limits.maxBlockSize);
      if (!list) { perRow.push(NOT_LOOKED_UP.tooLarge(limits)); skipped.tooLarge++; continue; }
      const fresh = list.filter((a) => !seen.has(a));
      if (ips.length + fresh.length > limits.maxLookups) {
        perRow.push(NOT_LOOKED_UP.overCap(limits));
        skipped.overCap++;
        continue;
      }
      for (const a of fresh) { seen.add(a); ips.push(a); }
      perRow.push(list);
    }
    return { ips, perRow, skipped };
  }

  // One output row per looked-up IP, carrying its entry's cloud columns, so
  // the CSV stays flat. Rows that were not looked up keep one line each.
  // lookups: [{ results: Map ip -> result, fields(result, reason) -> columns }],
  // one per lookup that ran (reverse DNS, Shodan).
  function expand(rows, planned, lookups) {
    const out = [];
    const cells = (fn) => Object.assign({}, ...lookups.map(fn));
    rows.forEach((row, i) => {
      const p = planned.perRow[i];
      if (!Array.isArray(p)) {
        out.push({ ...row, ip: '', ...cells((l) => l.fields(null, p || '')) });
        return;
      }
      for (const ip of p) {
        out.push({ ...row, ip, ...cells((l) => {
          const r = l.results.get(ip);
          return l.fields(r || null, r ? '' : NOT_LOOKED_UP.stopped());
        }) });
      }
    });
    return out;
  }

  function count(results) {
    const totals = {};
    for (const r of results.values()) totals[r.type] = (totals[r.type] || 0) + 1;
    return totals;
  }

  const api = { LIMITS, plan, expand, count };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else (root.CTV = root.CTV || {}).rdnsPlan = api;
})(this);
