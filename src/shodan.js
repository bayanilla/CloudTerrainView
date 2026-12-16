// Shodan lookups through InternetDB (https://internetdb.shodan.io), Shodan's
// free, keyless API. It answers from data Shodan already collected, so the
// client's hosts are never contacted. It does reveal the addresses to Shodan,
// which is why the page keeps it off until someone turns it on.
//
// Interface:
//   URL, STATUS
//   parseReply(status, json) -> { status, ports, hostnames, tags, vulns, detail? }
//   lookupAll(ips, opts)     -> Promise<Map ip -> result>
//   fields(result, reason)   -> { shodan, ports, cves, shodanTags, shodanHostnames }
(function (root) {
  'use strict';

  const node = typeof module !== 'undefined' && module.exports;
  const ip = node ? require('./ip') : root.CTV.ip;
  const lookup = node ? require('./lookup') : root.CTV.lookup;

  const URL = 'https://internetdb.shodan.io/';

  const STATUS = {
    OPEN_PORTS: 'Open ports',
    NO_PORTS: 'No open ports',
    NO_DATA: 'Not in Shodan',
    FAILED: 'Lookup failed',
  };

  const empty = { ports: [], hostnames: [], tags: [], vulns: [] };
  const failed = (detail) => ({ status: STATUS.FAILED, ...empty, detail });

  const list = (value, keep) => (Array.isArray(value) ? [...new Set(value.filter(keep))] : []);
  const isText = (v) => typeof v === 'string' && v.trim() !== '';
  const isPort = (v) => Number.isInteger(v) && v >= 0 && v <= 65535;

  // InternetDB answers 200 with { ports, hostnames, tags, vulns, cpes } for
  // an address it has seen, and 404 for one it hasn't.
  function parseReply(status, json) {
    if (status === 404) return { status: STATUS.NO_DATA, ...empty };
    if (status === 429) return failed('Rate limited (HTTP 429)');
    if (status !== 200) return failed('HTTP ' + status);
    if (!json || typeof json !== 'object' || Array.isArray(json)) return failed('Unreadable reply');
    const result = {
      ports: list(json.ports, isPort).sort((a, b) => a - b),
      hostnames: list(json.hostnames, isText),
      tags: list(json.tags, isText),
      vulns: list(json.vulns, isText).sort(),
    };
    return { status: result.ports.length ? STATUS.OPEN_PORTS : STATUS.NO_PORTS, ...result };
  }

  async function lookupOne(address, fetchFn, timeoutMs, signal) {
    const r = ip.parse(String(address || '').trim());
    if (!r || r.start !== r.end) return failed('Not an IP address');
    try {
      const reply = await lookup.fetchJson(URL + encodeURIComponent(ip.format(r.family, r.start)),
        { headers: { accept: 'application/json' } }, { fetch: fetchFn, timeoutMs, signal });
      return parseReply(reply.status, reply.json);
    } catch (err) {
      return failed(err && err.message === 'Timed out' ? 'Timed out' : 'Network error');
    }
  }

  // InternetDB is a free service, so lookups run two at a time by default.
  function lookupAll(ips, options) {
    const { fetch: fetchFn, concurrency = 2, timeoutMs = 8000, signal, onProgress } = options || {};
    return lookup.runAll(ips, (a) => lookupOne(a, fetchFn, timeoutMs, signal), { concurrency, signal, onProgress });
  }

  // The table and CSV columns for one looked-up IP (result), or for a row
  // that wasn't looked up (reason).
  function fields(result, reason) {
    if (!result) return { shodan: reason || '', ports: '', cves: '', shodanTags: '', shodanHostnames: '' };
    return {
      shodan: result.detail ? `${result.status}: ${result.detail}` : result.status,
      ports: result.ports.join(' '),
      cves: result.vulns.join(' '),
      shodanTags: result.tags.join(' '),
      shodanHostnames: result.hostnames.join(' '),
    };
  }

  function count(results) {
    const totals = { [STATUS.OPEN_PORTS]: 0, [STATUS.NO_PORTS]: 0, [STATUS.NO_DATA]: 0, [STATUS.FAILED]: 0, withCves: 0 };
    for (const r of results.values()) {
      totals[r.status]++;
      if (r.vulns.length) totals.withCves++;
    }
    return totals;
  }

  const api = { URL, STATUS, parseReply, lookupAll, fields, count };
  if (node) module.exports = api;
  else (root.CTV = root.CTV || {}).shodan = api;
})(this);
