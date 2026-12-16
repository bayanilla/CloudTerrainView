// IP address math for both families. Every address range is
// { family, start, end }: family is 4 or 6, start and end are inclusive
// BigInts, so single IPs, CIDRs and dash ranges of either family all
// compare the same way. Nothing outside this file needs to know how an
// address is written.
(function (root) {
  'use strict';

  const BITS = { 4: 32, 6: 128 };
  const OCTETS = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
  const HEX_GROUP = /^[0-9a-f]{1,4}$/i;

  // "10.1.2.3" -> BigInt, or null if it is not a valid dotted quad.
  function v4Value(text) {
    const m = OCTETS.exec(text);
    if (!m) return null;
    let n = 0n;
    for (let i = 1; i <= 4; i++) {
      const octet = Number(m[i]);
      if (octet > 255) return null;
      n = n * 256n + BigInt(octet);
    }
    return n;
  }

  // "2600:1f18::1", "::", "::ffff:1.2.3.4" -> BigInt, or null if invalid.
  function v6Value(text) {
    // An IPv4 tail (::ffff:1.2.3.4) stands in for the last two groups.
    const embedded = /^(.*:)(\d+\.\d+\.\d+\.\d+)$/.exec(text);
    if (embedded) {
      const v4 = v4Value(embedded[2]);
      if (v4 === null) return null;
      text = embedded[1] + (v4 >> 16n).toString(16) + ':' + (v4 & 0xffffn).toString(16);
    }

    const halves = text.split('::');
    if (halves.length > 2) return null;
    const groupsOf = (half) => (half === '' ? [] : half.split(':'));
    const head = groupsOf(halves[0]);
    const tail = halves.length === 2 ? groupsOf(halves[1]) : [];
    const groups = [...head, ...tail];
    if (!groups.every((g) => HEX_GROUP.test(g))) return null;
    const missing = 8 - groups.length;
    if (halves.length === 2 ? missing < 1 : missing !== 0) return null;

    let n = 0n;
    for (const g of [...head, ...Array(missing).fill('0'), ...tail]) n = (n << 16n) + BigInt('0x' + g);
    return n;
  }

  // Address text -> { family, value }, or null.
  function address(text) {
    const family = text.includes(':') ? 6 : 4;
    const value = family === 6 ? v6Value(text) : v4Value(text);
    return value === null ? null : { family, value };
  }

  // "10.1.2.3", "10.1.2.3/24", "10.0.0.1-10.0.0.20", "2600:1f18::/36",
  // "2600::1-2600::ff" -> { family, start, end }, or null if invalid.
  // Host bits are ignored, so 10.1.2.3/24 covers 10.1.2.0 - 10.1.2.255.
  function parse(text) {
    const dash = text.split('-');
    if (dash.length === 2) {
      const a = address(dash[0]);
      const b = address(dash[1]);
      if (!a || !b || a.family !== b.family || b.value < a.value) return null;
      return { family: a.family, start: a.value, end: b.value };
    }
    if (dash.length !== 1) return null;

    const [ip, bitsText, extra] = text.split('/');
    if (extra !== undefined) return null;
    const a = address(ip);
    if (!a) return null;
    const maxBits = BITS[a.family];
    if (bitsText !== undefined && !/^\d{1,3}$/.test(bitsText)) return null;
    const bits = bitsText === undefined ? maxBits : Number(bitsText);
    if (bits > maxBits) return null;
    const hostBits = BigInt(maxBits - bits);
    const start = (a.value >> hostBits) << hostBits;
    return { family: a.family, start, end: start + (1n << hostBits) - 1n };
  }

  // How range a relates to range b: 'inside' (a fully within b),
  // 'partial' (they overlap), or null (no overlap, or different families).
  function relation(a, b) {
    if (a.family !== b.family || a.end < b.start || a.start > b.end) return null;
    return a.start >= b.start && a.end <= b.end ? 'inside' : 'partial';
  }

  // Sort order: IPv4 before IPv6, then by start, wider blocks first.
  function compare(a, b) {
    if (a.family !== b.family) return a.family - b.family;
    if (a.start !== b.start) return a.start < b.start ? -1 : 1;
    return a.end === b.end ? 0 : a.end > b.end ? -1 : 1;
  }

  // Number of addresses, ready to show: an exact Number while it is safe
  // (all of IPv4, small IPv6 blocks), "2^64" for big CIDR-sized blocks,
  // otherwise the exact count as a decimal string.
  function count(range) {
    const n = range.end - range.start + 1n;
    if (n <= BigInt(Number.MAX_SAFE_INTEGER)) return Number(n);
    if ((n & (n - 1n)) === 0n) return '2^' + (n.toString(2).length - 1);
    return n.toString();
  }

  // BigInt -> "10.1.2.3" or the canonical compressed IPv6 text.
  function format(family, value) {
    if (family === 4) return [24n, 16n, 8n, 0n].map((s) => (value >> s) & 255n).join('.');
    const groups = [];
    for (let s = 112n; s >= 0n; s -= 16n) groups.push(((value >> s) & 0xffffn).toString(16));
    // Compress the longest run of two or more zero groups (RFC 5952).
    let best = [-1, 0];
    for (let i = 0; i < 8;) {
      let j = i;
      while (j < 8 && groups[j] === '0') j++;
      if (j - i > best[1]) best = [i, j - i];
      i = j > i ? j : i + 1;
    }
    if (best[1] < 2) return groups.join(':');
    return groups.slice(0, best[0]).join(':') + '::' + groups.slice(best[0] + best[1]).join(':');
  }

  // The part of range a that lies inside range b, or null.
  function overlap(a, b) {
    if (!relation(a, b)) return null;
    return { family: a.family, start: a.start > b.start ? a.start : b.start, end: a.end < b.end ? a.end : b.end };
  }

  // Every address in a range as text, or null when there are more than max.
  function addresses(range, max) {
    if (range.end - range.start + 1n > BigInt(max)) return null;
    const list = [];
    for (let v = range.start; v <= range.end; v++) list.push(format(range.family, v));
    return list;
  }

  const api = { parse, relation, overlap, compare, count, format, addresses };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else (root.CTV = root.CTV || {}).ip = api;
})(this);
