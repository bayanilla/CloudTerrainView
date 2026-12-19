// Shodan lookups. Without an API key they go to InternetDB
// (https://internetdb.shodan.io), Shodan's free, keyless API; with the
// viewer's own key they go to the Shodan API's host lookup, which adds the
// organisation and when Shodan last saw the host. Either way Shodan answers
// from data it already collected, so the client's hosts are never contacted.
// It does reveal the addresses to Shodan, which is why the page keeps it off
// until someone turns it on.
//
// Interface:
//   URL, API_URL, STATUS
//   parseReply(status, json)    -> InternetDB reply -> { status, ports, hostnames, tags, vulns, org, lastSeen, services, detail? }
//   parseApiReply(status, json) -> Shodan API host reply -> the same shape
//   lookupAll(ips, opts)        -> Promise<Map ip -> result>; opts.apiKey picks the API
//   fields(result, reason)      -> { shodan, ports, cves, shodanTags, shodanHostnames, shodanOrg, shodanLastSeen }
//   inShodan(row)               -> true when the row's address has a Shodan record
(function (root) {
  'use strict';

  const node = typeof module !== 'undefined' && module.exports;
  const ip = node ? require('./ip') : root.CTV.ip;
  const lookup = node ? require('./lookup') : root.CTV.lookup;

  const URL = 'https://internetdb.shodan.io/';
  const API_URL = 'https://api.shodan.io/shodan/host/';

  const STATUS = {
    OPEN_PORTS: 'Open ports',
    NO_PORTS: 'No open ports',
    NO_DATA: 'Not in Shodan',
    FAILED: 'Lookup failed',
  };

  const empty = { ports: [], hostnames: [], tags: [], vulns: [], org: '', lastSeen: '', services: [] };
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
    return found(json, json.vulns, '', '', []);
  }

  // What the Shodan API saw on each port: page title, server header,
  // product and the start of the banner, for misconfig.js. InternetDB has
  // none of this, so its results carry an empty list.
  function servicesOf(data) {
    const out = [];
    for (const b of Array.isArray(data) ? data : []) {
      if (!b || !isPort(b.port)) continue;
      const http = b.http && typeof b.http === 'object' ? b.http : {};
      const ssl = b.ssl && typeof b.ssl === 'object' ? b.ssl : {};
      const cert = ssl.cert && typeof ssl.cert === 'object' ? ssl.cert : {};
      out.push({
        port: b.port,
        title: isText(http.title) ? http.title.trim().slice(0, 200) : '',
        server: isText(http.server) ? http.server.trim().slice(0, 200) : '',
        product: isText(b.product) ? b.product.trim() : '',
        banner: isText(b.data) ? b.data.slice(0, 2000) : '',
        certExpired: cert.expired === true,
      });
    }
    return out;
  }

  function found(json, vulns, org, lastSeen, services) {
    const result = {
      ports: list(json.ports, isPort).sort((a, b) => a - b),
      hostnames: list(json.hostnames, isText),
      tags: list(json.tags, isText),
      vulns: list(vulns, isText).sort(),
      org,
      lastSeen,
      services,
    };
    return { status: result.ports.length ? STATUS.OPEN_PORTS : STATUS.NO_PORTS, ...result };
  }

  // The Shodan API answers 200 with the host, 404 for an address it hasn't
  // seen, 401 for a bad key. vulns is a list of CVE ids at the top level in
  // current replies; older replies only carried them per banner, as an
  // object keyed by CVE id, so both are read.
  function parseApiReply(status, json) {
    if (status === 404) return { status: STATUS.NO_DATA, ...empty };
    if (status === 401) return failed('Invalid API key (HTTP 401)');
    if (status === 403) return failed('API key not allowed (HTTP 403)');
    if (status === 429) return failed('Rate limited (HTTP 429)');
    if (status !== 200) return failed('HTTP ' + status);
    if (!json || typeof json !== 'object' || Array.isArray(json)) return failed('Unreadable reply');
    const vulns = [];
    const addVulns = (v) => {
      if (Array.isArray(v)) vulns.push(...v);
      else if (v && typeof v === 'object') vulns.push(...Object.keys(v));
    };
    addVulns(json.vulns);
    if (Array.isArray(json.data)) for (const banner of json.data) addVulns(banner && banner.vulns);
    const org = isText(json.org) ? json.org.trim() : '';
    const lastSeen = isText(json.last_update) ? json.last_update.trim().slice(0, 10) : '';
    return found(json, vulns, org, lastSeen, servicesOf(json.data));
  }

  async function lookupOne(address, apiKey, fetchFn, timeoutMs, signal) {
    const r = ip.parse(String(address || '').trim());
    if (!r || r.start !== r.end) return failed('Not an IP address');
    const text = encodeURIComponent(ip.format(r.family, r.start));
    const url = apiKey ? `${API_URL}${text}?key=${encodeURIComponent(apiKey)}` : URL + text;
    try {
      const reply = await lookup.fetchJson(url, { headers: { accept: 'application/json' } }, { fetch: fetchFn, timeoutMs, signal });
      return (apiKey ? parseApiReply : parseReply)(reply.status, reply.json);
    } catch (err) {
      return failed(err && err.message === 'Timed out' ? 'Timed out' : 'Network error');
    }
  }

  // Without a key: InternetDB, two at a time. With a key: the Shodan API,
  // one at a time and one a second, its usual rate limit. A rejected key
  // stops the run, since every other lookup would fail the same way.
  function lookupAll(ips, options) {
    const { fetch: fetchFn, signal, onProgress } = options || {};
    const apiKey = String((options && options.apiKey) || '').trim();
    const {
      concurrency = apiKey ? 1 : 2, intervalMs = apiKey ? 1000 : 0, timeoutMs = apiKey ? 10000 : 8000,
    } = options || {};
    const local = new AbortController();
    const stop = () => local.abort();
    if (signal) {
      if (signal.aborted) local.abort();
      signal.addEventListener('abort', stop);
    }
    const work = async (a) => {
      const result = await lookupOne(a, apiKey, fetchFn, timeoutMs, local.signal);
      // Stop after this result is recorded, so the reason still shows.
      if (apiKey && result.detail && /HTTP 40[13]/.test(result.detail)) setTimeout(stop, 0);
      return result;
    };
    return lookup.runAll(ips, work, { concurrency, intervalMs, signal: local.signal, onProgress })
      .finally(() => { if (signal) signal.removeEventListener('abort', stop); });
  }

  // The table and CSV columns for one looked-up IP (result), or for a row
  // that wasn't looked up (reason).
  function fields(result, reason) {
    if (!result) {
      return { shodan: reason || '', ports: '', cves: '', shodanTags: '', shodanHostnames: '', shodanOrg: '', shodanLastSeen: '' };
    }
    return {
      shodan: result.detail ? `${result.status}: ${result.detail}` : result.status,
      ports: result.ports.join(' '),
      cves: result.vulns.join(' '),
      shodanTags: result.tags.join(' '),
      shodanHostnames: result.hostnames.join(' '),
      shodanOrg: result.org,
      shodanLastSeen: result.lastSeen,
    };
  }

  // A row from fields() whose address Shodan has a record of, open ports
  // or not. Rows Shodan hasn't seen, rows that failed or weren't looked
  // up are all false.
  function inShodan(row) {
    return Boolean(row) && (row.shodan === STATUS.OPEN_PORTS || row.shodan === STATUS.NO_PORTS);
  }

  function count(results) {
    const totals = { [STATUS.OPEN_PORTS]: 0, [STATUS.NO_PORTS]: 0, [STATUS.NO_DATA]: 0, [STATUS.FAILED]: 0, withCves: 0 };
    for (const r of results.values()) {
      totals[r.status]++;
      if (r.vulns.length) totals.withCves++;
    }
    return totals;
  }

  const api = { URL, API_URL, STATUS, parseReply, parseApiReply, lookupAll, fields, inShodan, count };
  if (node) module.exports = api;
  else (root.CTV = root.CTV || {}).shodan = api;
})(this);
