// IPv4 address math. Every address range is a pair of unsigned 32-bit
// integers { start, end }, inclusive, so CIDRs, single IPs and dash ranges
// all compare the same way.
(function (root) {
  'use strict';

  const OCTETS = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

  // "10.1.2.3" -> integer, or null if it is not a valid dotted quad.
  function toInt(ip) {
    const m = OCTETS.exec(ip);
    if (!m) return null;
    let n = 0;
    for (let i = 1; i <= 4; i++) {
      const octet = Number(m[i]);
      if (octet > 255) return null;
      n = n * 256 + octet;
    }
    return n;
  }

  function toIp(n) {
    return [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
  }

  // "10.1.2.3/24" or "10.1.2.3" -> { start, end }, or null if invalid.
  // Host bits are ignored, so 10.1.2.3/24 covers 10.1.2.0 - 10.1.2.255.
  function parseCidr(text) {
    const [ip, bitsText, extra] = text.split('/');
    if (extra !== undefined) return null;
    const base = toInt(ip);
    if (base === null) return null;
    const bitsString = bitsText === undefined ? '32' : bitsText;
    if (!/^\d{1,2}$/.test(bitsString)) return null;
    const bits = Number(bitsString);
    if (bits > 32) return null;
    const size = 2 ** (32 - bits);
    const start = Math.floor(base / size) * size;
    return { start, end: start + size - 1 };
  }

  // "10.0.0.1-10.0.0.20" -> { start, end }, or null if invalid or reversed.
  function parseDashRange(text) {
    const parts = text.split('-');
    if (parts.length !== 2) return null;
    const start = toInt(parts[0]);
    const end = toInt(parts[1]);
    if (start === null || end === null || end < start) return null;
    return { start, end };
  }

  // How range a relates to range b: 'inside' (a fully within b),
  // 'partial' (they overlap), or null (no overlap).
  function relation(a, b) {
    if (a.end < b.start || a.start > b.end) return null;
    return a.start >= b.start && a.end <= b.end ? 'inside' : 'partial';
  }

  function size(range) {
    return range.end - range.start + 1;
  }

  const api = { toInt, toIp, parseCidr, parseDashRange, relation, size };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else (root.CTV = root.CTV || {}).ipv4 = api;
})(this);
