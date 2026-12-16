// Forgiving parser for whatever an analyst pastes into the box: one per
// line, comma or semicolon separated, spaces, tabs, a CSV column with a
// header, defanged IPs like 10[.]0[.]0[.]1 or 2600[:]1f18[::]1, bracketed
// or zoned IPv6, single IPs, CIDRs and dash ranges. Anything it can't use
// is reported back, never silently dropped.
(function (root) {
  'use strict';

  const ip = typeof module !== 'undefined' && module.exports ? require('./ip') : root.CTV.ip;

  const SEPARATORS = /[\s,;|"'`<>{}()\[\]]+/;
  // An IPv4 address with an optional /bits or -endIP, not glued to more digits or dots.
  const IPV4_TOKEN = /(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?:\/\d{1,3}|-\d{1,3}(?:\.\d{1,3}){3})?(?![\d.])/;
  // Hex, colons and dots, with an optional /bits or -endIP.
  const IPV6_CHARS = /^[0-9a-f:.]+(?:\/\d+|-[0-9a-f:.]+)?$/i;
  const ZONE_ID = /%[\w.]+(?=$|[\/-])/g; // fe80::1%eth0
  const DOTTED_DIGITS = /\d+\.\d+\.\d+/;
  const SHORT_RANGE = /^-(\d{1,3})$/; // the "-50" in 10.0.0.1-50

  function normalise(text) {
    return String(text || '')
      .replace(/\[\.\]|\(\.\)|\{\.\}|\[dot\]/gi, '.') // defanged dots
      .replace(/\[:\]|([0-9a-f])\[::\]/gi, (m, hex) => (hex ? hex + '::' : ':')) // defanged colons
      // "a - b" ranges with en/em dashes, on one line only: a bulleted list
      // ("- 1.2.3.4" on the next line) must not join into a range.
      .replace(/(\d)[ \t]*[-\u2013\u2014][ \t]*(\d)/g, '$1-$2')
      .replace(/([0-9a-f:])[ \t]*[-\u2013\u2014][ \t]*(?=[0-9a-f]*:)/gi, '$1-'); // same for IPv6
  }

  // IPv6-shaped: only hex, colons and dots, with a "::" or nearly all eight
  // groups. Stops times (12:30:45) and MACs from being read as addresses.
  function looksLikeIpv6(token) {
    return IPV6_CHARS.test(token) && (token.includes('::') || token.split(':').length > 6);
  }

  // Returns:
  //   entries: [{ input, family, start, end }]  unique, in the order first seen
  //   invalid: ["10.0.0.300", "1::2::3", ...]   looked like an IP but isn't valid
  //   ignored: ["ip_address", ...]              not an address at all (headers, notes)
  function parse(text) {
    const result = { entries: [], invalid: [], ignored: [] };
    const seen = new Set();

    for (const token of normalise(text).split(SEPARATORS)) {
      if (!token) continue;

      let value;
      const unzoned = token.replace(ZONE_ID, '');
      if (looksLikeIpv6(unzoned)) {
        value = unzoned;
      } else {
        const found = IPV4_TOKEN.exec(token);
        if (!found) {
          (DOTTED_DIGITS.test(token) ? result.invalid : result.ignored).push(token);
          continue;
        }
        value = found[0];
        const rest = token.slice(found.index + value.length);
        const short = SHORT_RANGE.exec(rest);
        if (short && !value.includes('-') && !value.includes('/')) {
          value += '-' + value.replace(/\d+$/, short[1]); // 10.0.0.1-50 -> 10.0.0.1-10.0.0.50
        } else if (/^[-\/]/.test(rest)) {
          result.invalid.push(token); // e.g. 10.0.0.0/8888: never cut a token short silently
          continue;
        }
      }

      const range = ip.parse(value);
      if (!range) { result.invalid.push(token); continue; }

      const key = range.family + ':' + range.start + '-' + range.end;
      if (seen.has(key)) continue;
      seen.add(key);
      result.entries.push({ input: value, ...range });
    }
    return result;
  }

  const api = { parse };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else (root.CTV = root.CTV || {}).input = api;
})(this);
