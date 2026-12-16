// Which addresses to reverse-look-up for a set of AWS match rows, and how
// the answers fold back into flat, spreadsheet-friendly rows.
//
// Only the part of an entry that sits inside the matched AWS prefix is
// looked up; "No match" rows never are. Blocks bigger than a /24 are not
// expanded, and a run stops adding blocks at the lookup limit. Every row
// that is skipped says why, so nothing goes missing silently.
//
// Interface:
//   plan(rows, limits?)            -> { ips, perRow, skipped: { tooLarge, overCap } }
//   expand(rows, planned, results) -> rows with ip, ptr and hostType added
//   count(results)                 -> { [type]: n }
(function (root) {
  'use strict';

  const LIMITS = { maxLookups: 1024, maxBlockSize: 256 };

  const NOT_LOOKED_UP = {
    tooLarge: () => 'Not looked up: block larger than /24',
    overCap: (limits) => `Not looked up: over the ${limits.maxLookups.toLocaleString('en-US')} lookup limit`,
    stopped: () => 'Not looked up: stopped',
  };

  // ---- Address expansion ----------------------------------------------
  // The only code here that knows address syntax. It reads the row's
  // `input` and `awsPrefix` strings itself rather than leaning on the
  // address-math module, so that module can change underneath it.

  // The addresses of a match row that are inside its AWS prefix, as plain
  // strings, or null when there are more than maxBlockSize of them.
  // IPv6: only a single address (or /128) is expanded.
  function addressesOf(row, maxBlockSize) {
    if (row.input.includes(':')) {
      const [ip, bits] = row.input.split('/');
      return bits === undefined || bits === '128' ? [ip] : null;
    }
    const entry = ipv4Block(row.input);
    const prefix = ipv4Block(row.awsPrefix);
    if (!entry || !prefix) return null;
    const start = Math.max(entry.start, prefix.start);
    const end = Math.min(entry.end, prefix.end);
    if (end < start || end - start + 1 > maxBlockSize) return null;
    const list = [];
    for (let n = start; n <= end; n++) list.push([n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.'));
    return list;
  }

  // "a.b.c.d", "a.b.c.d/n" or "a.b.c.d-e.f.g.h" -> { start, end } as
  // integers, or null. Input has already been validated upstream.
  function ipv4Block(text) {
    const toInt = (ip) => {
      const o = /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(ip);
      return o ? ((+o[1] * 256 + +o[2]) * 256 + +o[3]) * 256 + +o[4] : null;
    };
    const [a, b] = String(text || '').split('-');
    if (b !== undefined) {
      const start = toInt(a);
      const end = toInt(b);
      return start === null || end === null ? null : { start, end };
    }
    const [ip, bits = '32'] = a.split('/');
    const base = toInt(ip);
    if (base === null) return null;
    const size = 2 ** (32 - Number(bits));
    const start = Math.floor(base / size) * size;
    return { start, end: start + size - 1 };
  }

  // perRow[i] is, for rows[i]: null (no AWS match), an array of its IPs, or
  // the reason it was not looked up.
  function plan(rows, limits = LIMITS) {
    const ips = [];
    const seen = new Set();
    const perRow = [];
    const skipped = { tooLarge: 0, overCap: 0 };

    for (const row of rows) {
      if (row.match === 'No match') { perRow.push(null); continue; }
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
