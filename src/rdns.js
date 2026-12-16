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
(function (root) {
  'use strict';

  const RESOLVERS = [
    { id: 'cloudflare', label: 'Cloudflare', url: 'https://cloudflare-dns.com/dns-query', headers: { accept: 'application/dns-json' } },
    { id: 'google', label: 'Google Public DNS', url: 'https://dns.google/resolve', headers: {} },
  ];

  const TYPES = {
    GENERIC_EC2: 'Generic EC2 hostname',
    AWS_SERVICE: 'AWS service hostname',
    CUSTOM: 'Custom hostname',
    NO_PTR: 'No PTR',
    FAILED: 'Lookup failed',
  };

  // AWS's default public names: ec2-3-80-12-4.compute-1.amazonaws.com in
  // us-east-1, ec2-...<region>.compute.amazonaws.com everywhere else,
  // GovCloud (us-gov-west-1) included.
  const GENERIC_EC2 = /^ec2-\d{1,3}(?:-\d{1,3}){3}\.(?:compute-1|[a-z]{2}(?:-gov)?-[a-z]+-\d+\.compute)\.amazonaws\.com(?:\.cn)?$/;
  // Other AWS-owned names (CloudFront, S3, ELB, Global Accelerator): AWS's
  // name, not the client's, but not an EC2 default either.
  const AWS_OWNED = /(?:^|\.)(?:amazonaws\.com(?:\.cn)?|cloudfront\.net|awsglobalaccelerator\.com)$/;

  const RCODES = { 1: 'FORMERR', 2: 'SERVFAIL', 4: 'NOTIMP', 5: 'REFUSED' };
  const PTR = 12;

  // ---- Names ----------------------------------------------------------
  // Self-contained on purpose: takes plain address strings and does not
  // depend on the address-math module.

  // "3.80.12.4" -> [3, 80, 12, 4], or null.
  function ipv4Octets(text) {
    const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(text);
    const octets = m && m.slice(1).map(Number);
    return octets && octets.every((o) => o <= 255) ? octets : null;
  }

  function reverseName(ip) {
    const text = String(ip || '').trim();
    const octets = ipv4Octets(text);
    if (octets) return octets.reverse().join('.') + '.in-addr.arpa';
    const hex = ipv6Hex(text);
    return hex ? hex.split('').reverse().join('.') + '.ip6.arpa' : null;
  }

  // "2600:1f18::1" -> 32 lowercase hex digits, or null.
  function ipv6Hex(text) {
    if (!text.includes(':') || !/^[0-9a-f:.]+$/i.test(text)) return null;
    const halves = text.split('::');
    if (halves.length > 2) return null;
    const groups = halves.map((h) => (h ? h.split(':') : []));
    const last = groups[groups.length - 1];
    if (last.length && last[last.length - 1].includes('.')) { // ::ffff:1.2.3.4
      const o = ipv4Octets(last.pop());
      if (!o) return null;
      last.push((o[0] * 256 + o[1]).toString(16), (o[2] * 256 + o[3]).toString(16));
    }
    const count = groups.reduce((sum, g) => sum + g.length, 0);
    const fill = halves.length === 2 ? 8 - count : 0;
    if (halves.length === 2 ? fill < 1 : count !== 8) return null;
    const all = [...groups[0], ...Array(fill).fill('0'), ...(groups[1] || [])];
    if (!all.every((g) => /^[0-9a-f]{1,4}$/i.test(g))) return null;
    return all.map((g) => g.padStart(4, '0')).join('').toLowerCase();
  }

  function normaliseHostname(name) {
    return String(name || '').trim().toLowerCase().replace(/\.+$/, '');
  }

  function classify(hostname) {
    const name = normaliseHostname(hostname);
    if (!name) return TYPES.NO_PTR;
    if (GENERIC_EC2.test(name)) return TYPES.GENERIC_EC2;
    if (AWS_OWNED.test(name)) return TYPES.AWS_SERVICE;
    return TYPES.CUSTOM;
  }

  // ---- Resolver replies -----------------------------------------------

  const failed = (detail) => ({ hostname: '', type: TYPES.FAILED, detail });
  const RANK = [TYPES.GENERIC_EC2, TYPES.AWS_SERVICE, TYPES.CUSTOM];

  // DoH JSON reply -> result. Several PTRs are joined with spaces and the
  // most telling type wins (a generic EC2 name is the headline finding).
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
    const controller = new AbortController();
    const stop = () => controller.abort();
    if (signal) signal.addEventListener('abort', stop);
    let timer;
    const timeout = new Promise((_, reject) => {
      timer = setTimeout(() => { controller.abort(); reject(new Error('Timed out')); }, timeoutMs);
    });
    try {
      const url = `${resolver.url}?name=${encodeURIComponent(name)}&type=PTR`;
      const response = await Promise.race([fetchFn(url, {
        headers: resolver.headers, signal: controller.signal, credentials: 'omit', referrerPolicy: 'no-referrer',
      }), timeout]);
      if (!response.ok) return failed('HTTP ' + response.status);
      return parseAnswer(await Promise.race([response.json(), timeout]));
    } catch (err) {
      return failed(err && err.message === 'Timed out' ? 'Timed out' : 'Network error');
    } finally {
      clearTimeout(timer);
      if (signal) signal.removeEventListener('abort', stop);
    }
  }

  // Look up every ip, at most `concurrency` at a time. Stopping through
  // `signal` drops unfinished lookups: they are absent from the map, not
  // reported as failures.
  async function lookupAll(ips, options) {
    const {
      resolver = RESOLVERS[0].id, fetch: fetchFn, concurrency = 6, timeoutMs = 5000, signal, onProgress,
    } = options || {};
    const chosen = resolverById(resolver);
    const results = new Map();
    let next = 0;
    const stopped = () => Boolean(signal && signal.aborted);

    async function worker() {
      while (next < ips.length && !stopped()) {
        const ip = ips[next++];
        const result = await lookupOne(ip, chosen, fetchFn, timeoutMs, signal);
        if (stopped()) return;
        results.set(ip, result);
        if (onProgress) onProgress(results.size, ips.length);
      }
    }
    await Promise.all(Array.from({ length: Math.min(concurrency, ips.length) }, worker));
    return results;
  }

  const api = { RESOLVERS, TYPES, reverseName, classify, parseAnswer, lookupAll };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else (root.CTV = root.CTV || {}).rdns = api;
})(this);
