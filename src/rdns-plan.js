// Which addresses to reverse-look-up for a set of AWS match rows, and how
// the answers fold back into flat, spreadsheet-friendly rows.
//
// Only the part of an entry that sits inside the matched AWS prefix is
// looked up; rows outside AWS never are. Blocks of more than 256 addresses
// (a /24, or a /120 in IPv6) are not expanded, and a block that would push
// the run past the lookup limit is skipped while smaller ones after it still
// fit. Every row that is skipped says why, so nothing goes missing silently.
//
// Interface:
//   plan(rows, limits?)            -> { ips, perRow, skipped: { tooLarge, overCap } }
//   expand(rows, planned, results) -> rows with ip, ptr and hostType added
//   count(results)                 -> { [type]: n }
(function (root) {
  'use strict';

  const ip = typeof module !== 'undefined' && module.exports ? require('./ip') : root.CTV.ip;

  const LIMITS = { maxLookups: 1024, maxBlockSize: 256 };

  const NOT_LOOKED_UP = {
    tooLarge: (limits) => `Not looked up: more than ${limits.maxBlockSize} addresses`,
    overCap: (limits) => `Not looked up: over the ${limits.maxLookups.toLocaleString('en-US')} lookup limit`,
    stopped: () => 'Not looked up: stopped',
  };

  // The addresses of a match row that are inside its AWS prefix, as text,
  // or null when there are more than maxBlockSize of them. Works the same
  // for IPv4 and IPv6.
  function addressesOf(row, maxBlockSize) {
    return ip.addresses(row.overlap, maxBlockSize);
  }

  // perRow[i] is, for rows[i]: null (no AWS match), an array of its IPs, or
  // the reason it was not looked up.
  function plan(rows, limits = LIMITS) {
    const ips = [];
    const seen = new Set();
    const perRow = [];
    const skipped = { tooLarge: 0, overCap: 0 };

    for (const row of rows) {
      if (!row.inAws) { perRow.push(null); continue; }
      const list = addressesOf(row, limits.maxBlockSize);
      if (!list) { perRow.push(NOT_LOOKED_UP.tooLarge(limits)); skipped.tooLarge++; continue; }
      const fresh = list.filter((ip) => !seen.has(ip));
      if (ips.length + fresh.length > limits.maxLookups) {
        perRow.push(NOT_LOOKED_UP.overCap(limits));
        skipped.overCap++;
        continue;
      }
      for (const ip of fresh) { seen.add(ip); ips.push(ip); }
      perRow.push(list);
    }
    return { ips, perRow, skipped };
  }

  // One output row per looked-up IP, carrying its entry's AWS columns, so
  // the CSV stays flat. Rows that were not looked up keep one line each.
  function expand(rows, planned, results) {
    const out = [];
    rows.forEach((row, i) => {
      const p = planned.perRow[i];
      if (!Array.isArray(p)) { out.push({ ...row, ip: '', ptr: '', hostType: p || '' }); return; }
      for (const ip of p) {
        const r = results.get(ip);
        out.push({ ...row, ip, ptr: r ? r.hostname : '', hostType: r ? r.type : NOT_LOOKED_UP.stopped() });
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
