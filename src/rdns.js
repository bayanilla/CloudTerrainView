// Reverse DNS (PTR) through a public DNS-over-HTTPS resolver's JSON API.
// The question goes to the resolver (Cloudflare or Google), never to the
// client's hosts. It does reveal the addresses to that resolver, which is
// why the page keeps it off until someone turns it on.
//
// Interface:
//   RESOLVERS, TYPES
//   reverseName(ip)       -> "4.12.80.3.in-addr.arpa" (or ip6.arpa), or null
//   classify(hostname)    -> one of TYPES
//   parseAnswer(json)     -> { hostname, type, detail? }
//   lookupAll(ips, opts)  -> Promise<Map ip -> { hostname, type, detail? }>
//   fields(result, reason) -> { ptr, hostType } for the table and CSV
(function (root) {
  'use strict';

  const node = typeof module !== 'undefined' && module.exports;
  const ip = node ? require('./ip') : root.CTV.ip;
  const lookup = node ? require('./lookup') : root.CTV.lookup;

  const RESOLVERS = [
    { id: 'cloudflare', label: 'Cloudflare', url: 'https://cloudflare-dns.com/dns-query', headers: { accept: 'application/dns-json' } },
    { id: 'google', label: 'Google Public DNS', url: 'https://dns.google/resolve', headers: {} },
  ];

  const TYPES = {
    GENERIC_EC2: 'Generic EC2 hostname',
    GENERIC_GCE: 'Generic Google Cloud hostname',
    PROVIDER: 'Cloud provider hostname',
    CUSTOM: 'Custom hostname',
    NO_PTR: 'No PTR',
    FAILED: 'Lookup failed',
  };

  // AWS's default public names: ec2-3-80-12-4.compute-1.amazonaws.com in
  // us-east-1, ec2-...<region>.compute.amazonaws.com everywhere else,
  // GovCloud (us-gov-west-1) included.
  const GENERIC_EC2 = /^ec2-\d{1,3}(?:-\d{1,3}){3}\.(?:compute-1|[a-z]{2}(?:-gov)?-[a-z]+-\d+\.compute)\.amazonaws\.com(?:\.cn)?$/;
  // Google Compute Engine's default name for an external address:
  // 4.3.2.1.bc.googleusercontent.com for 1.2.3.4.
  const GENERIC_GCE = /^\d{1,3}(?:\.\d{1,3}){3}\.bc\.googleusercontent\.com$/;
  // Other provider-owned names (CloudFront, S3, ELB, Global Accelerator,
  // Azure cloudapp and App Service names, Google's): the provider's domain,
  // not the client's, but not a VM default either.
  const PROVIDER_OWNED = new RegExp('(?:^|\\.)(?:' + [
    'amazonaws\\.com(?:\\.cn)?', 'cloudfront\\.net', 'awsglobalaccelerator\\.com',
    'cloudapp\\.azure\\.com', 'cloudapp\\.net', 'azurewebsites\\.net', 'trafficmanager\\.net', 'azureedge\\.net',
    'cloudapp\\.usgovcloudapi\\.net', 'usgovcloudapp\\.net', 'azurewebsites\\.us',
    'googleusercontent\\.com', '1e100\\.net',
  ].join('|') + ')$');

  const RCODES = { 1: 'FORMERR', 2: 'SERVFAIL', 4: 'NOTIMP', 5: 'REFUSED' };
  const PTR = 12;

  // ---- Names ----------------------------------------------------------

  // "3.80.12.4" -> "4.12.80.3.in-addr.arpa", "2600::1" -> nibbles + ".ip6.arpa",
  // or null for anything that isn't one address.
  function reverseName(text) {
    const r = ip.parse(String(text || '').trim());
    if (!r || r.start !== r.end) return null;
    if (r.family === 4) return ip.format(4, r.start).split('.').reverse().join('.') + '.in-addr.arpa';
    return r.start.toString(16).padStart(32, '0').split('').reverse().join('.') + '.ip6.arpa';
  }

  function normaliseHostname(name) {
    return String(name || '').trim().toLowerCase().replace(/\.+$/, '');
  }

  function classify(hostname) {
    const name = normaliseHostname(hostname);
    if (!name) return TYPES.NO_PTR;
    if (GENERIC_EC2.test(name)) return TYPES.GENERIC_EC2;
    if (GENERIC_GCE.test(name)) return TYPES.GENERIC_GCE;
    if (PROVIDER_OWNED.test(name)) return TYPES.PROVIDER;
    return TYPES.CUSTOM;
  }

  // ---- Resolver replies -----------------------------------------------

  const failed = (detail) => ({ hostname: '', type: TYPES.FAILED, detail });
  const RANK = [TYPES.GENERIC_EC2, TYPES.GENERIC_GCE, TYPES.PROVIDER, TYPES.CUSTOM];

  // DoH JSON reply -> result. Several PTRs are joined with spaces and the
  // most telling type wins (a generic VM name is the headline finding).
  function parseAnswer(json) {
    if (!json || typeof json.Status !== 'number') return failed('Unreadable reply');
    if (json.Status === 3) return { hostname: '', type: TYPES.NO_PTR }; // NXDOMAIN
    if (json.Status !== 0) return failed(RCODES[json.Status] || 'DNS error ' + json.Status);
    const answers = Array.isArray(json.Answer) ? json.Answer : [];
    const names = [...new Set(answers
      .filter((a) => a && a.type === PTR && typeof a.data === 'string')
      .map((a) => normaliseHostname(a.data))
      .filter(Boolean))];
    if (!names.length) return { hostname: '', type: TYPES.NO_PTR };
    const types = names.map(classify);
    return { hostname: names.join(' '), type: RANK.find((t) => types.includes(t)) };
  }

  // ---- Lookups --------------------------------------------------------

  function resolverById(id) {
    const r = RESOLVERS.find((x) => x.id === id);
    if (!r) throw new Error('Unknown resolver: ' + id);
    return r;
  }

  async function lookupOne(ip, resolver, fetchFn, timeoutMs, signal) {
    const name = reverseName(ip);
    if (!name) return failed('Not an IP address');
    try {
      const url = `${resolver.url}?name=${encodeURIComponent(name)}&type=PTR`;
      const reply = await lookup.fetchJson(url, { headers: resolver.headers }, { fetch: fetchFn, timeoutMs, signal });
      if (!reply.ok) return failed('HTTP ' + reply.status);
      return parseAnswer(reply.json);
    } catch (err) {
      return failed(err && err.message === 'Timed out' ? 'Timed out' : 'Network error');
    }
  }

  // Look up every ip, at most `concurrency` at a time. Stopping through
  // `signal` drops unfinished lookups: they are absent from the map, not
  // reported as failures.
  function lookupAll(ips, options) {
    const {
      resolver = RESOLVERS[0].id, fetch: fetchFn, concurrency = 8, timeoutMs = 5000, signal, onProgress,
    } = options || {};
    let chosen;
    try { chosen = resolverById(resolver); } catch (err) { return Promise.reject(err); }
    return lookup.runAll(ips, (ip) => lookupOne(ip, chosen, fetchFn, timeoutMs, signal), { concurrency, signal, onProgress });
  }

  // The table and CSV columns for one looked-up IP (result), or for a row
  // that wasn't looked up (reason).
  function fields(result, reason) {
    return result ? { ptr: result.hostname, hostType: result.type } : { ptr: '', hostType: reason || '' };
  }

  const api = { RESOLVERS, TYPES, reverseName, classify, parseAnswer, lookupAll, fields };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else (root.CTV = root.CTV || {}).rdns = api;
})(this);
