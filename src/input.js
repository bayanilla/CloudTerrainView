// Forgiving parser for whatever an analyst pastes into the box: one per
// line, comma or semicolon separated, spaces, tabs, a CSV column with a
// header, defanged IPs like 10[.]0[.]0[.]1, single IPs, CIDRs and dash
// ranges. Anything it can't use is reported back, never silently dropped.
(function (root) {
  'use strict';

  const ipv4 = typeof module !== 'undefined' && module.exports ? require('./ipv4') : root.CTV.ipv4;

  const SEPARATORS = /[\s,;|"'`<>{}()\[\]]+/;
  // An IPv4 address with an optional /bits or -endIP, not glued to more digits or dots.
  const IPV4_TOKEN = /(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?:\/\d{1,3}|-\d{1,3}(?:\.\d{1,3}){3})?(?![\d.])/;
  const IPV6_TOKEN = /^[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}(?:\/\d{1,3})?$/i;
  const DOTTED_DIGITS = /\d+\.\d+\.\d+/;

  function normalise(text) {
    return String(text || '')
      .replace(/\[\.\]|\(\.\)|\{\.\}|\[dot\]/gi, '.') // defanged dots
      .replace(/(\d)\s*[-\u2013\u2014]\s*(\d)/g, '$1-$2'); // "a - b" ranges, en/em dashes
  }

  // Returns:
  //   entries:     [{ input, start, end }]  unique, in the order first seen
  //   invalid:     ["10.0.0.300", ...]      looked like an IP but isn't valid
  //   unsupported: ["2600:1f18::/36", ...]  IPv6, not handled yet
  //   ignored:     ["ip_address", ...]      not an address at all (headers, notes)
  function parse(text) {
    const result = { entries: [], invalid: [], unsupported: [], ignored: [] };
    const seen = new Set();

    for (const token of normalise(text).split(SEPARATORS)) {
      if (!token) continue;

      if (IPV6_TOKEN.test(token)) { result.unsupported.push(token); continue; }

      const found = IPV4_TOKEN.exec(token);
      if (!found) {
        (DOTTED_DIGITS.test(token) ? result.invalid : result.ignored).push(token);
        continue;
      }

      const value = found[0];
      const range = value.includes('-') ? ipv4.parseDashRange(value) : ipv4.parseCidr(value);
      if (!range) { result.invalid.push(token); continue; }

      const key = range.start + '-' + range.end;
      if (seen.has(key)) continue;
      seen.add(key);
      result.entries.push({ input: value, start: range.start, end: range.end });
    }
    return result;
  }

  const api = { parse };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else (root.CTV = root.CTV || {}).input = api;
})(this);
