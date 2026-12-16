const test = require('node:test');
const assert = require('node:assert/strict');
const shodan = require('../src/shodan');

const { STATUS } = shodan;
const reply = (json, status = 200) => ({ ok: status >= 200 && status < 300, status, json: async () => json });
const tick = () => new Promise((r) => setTimeout(r, 1));

// ---- Replies ----------------------------------------------------------

test('parseReply reads ports, CVEs, tags and hostnames', () => {
  const r = shodan.parseReply(200, {
    ip: '3.80.12.4', ports: [8080, 22, 443, 22], cpes: ['cpe:/a:openbsd:openssh'],
    hostnames: ['ec2-3-80-12-4.compute-1.amazonaws.com'], tags: ['cloud'], vulns: ['CVE-2024-2', 'CVE-2023-1'],
  });
  assert.deepEqual(r, {
    status: STATUS.OPEN_PORTS, ports: [22, 443, 8080], hostnames: ['ec2-3-80-12-4.compute-1.amazonaws.com'],
    tags: ['cloud'], vulns: ['CVE-2023-1', 'CVE-2024-2'],
  });
});

test('parseReply: a known address with no ports, and an unknown one', () => {
  assert.equal(shodan.parseReply(200, { ports: [], vulns: [] }).status, STATUS.NO_PORTS);
  assert.deepEqual(shodan.parseReply(404, { detail: 'No information available' }),
    { status: STATUS.NO_DATA, ports: [], hostnames: [], tags: [], vulns: [] });
});

test('parseReply: errors, rate limits and junk are failures with a reason', () => {
  assert.equal(shodan.parseReply(429, null).detail, 'Rate limited (HTTP 429)');
  assert.equal(shodan.parseReply(500, null).detail, 'HTTP 500');
  assert.equal(shodan.parseReply(200, null).detail, 'Unreadable reply');
  assert.equal(shodan.parseReply(200, [1, 2]).detail, 'Unreadable reply');
  // junk inside lists is dropped, not shown
  assert.deepEqual(shodan.parseReply(200, { ports: ['22', 99999, 80], vulns: [null, ''] }).ports, [80]);
});

// ---- Columns ----------------------------------------------------------

test('fields flattens a result for the table and CSV', () => {
  const r = shodan.parseReply(200, { ports: [443, 22], vulns: ['CVE-2023-1'], tags: ['cloud', 'vpn'], hostnames: ['a.example'] });
  assert.deepEqual(shodan.fields(r, ''), {
    shodan: 'Open ports', ports: '22 443', cves: 'CVE-2023-1', shodanTags: 'cloud vpn', shodanHostnames: 'a.example',
  });
  assert.equal(shodan.fields(shodan.parseReply(503, null), '').shodan, 'Lookup failed: HTTP 503');
  assert.equal(shodan.fields(null, 'Not looked up: stopped').shodan, 'Not looked up: stopped');
});

test('count tallies statuses and addresses with known CVEs', () => {
  const results = new Map([
    ['a', shodan.parseReply(200, { ports: [22], vulns: ['CVE-1'] })],
    ['b', shodan.parseReply(200, { ports: [80] })],
    ['c', shodan.parseReply(404, null)],
    ['d', shodan.parseReply(500, null)],
  ]);
  assert.deepEqual(shodan.count(results), {
    [STATUS.OPEN_PORTS]: 2, [STATUS.NO_PORTS]: 0, [STATUS.NO_DATA]: 1, [STATUS.FAILED]: 1, withCves: 1,
  });
});

// ---- Runner -----------------------------------------------------------

test('lookupAll asks InternetDB for each address, IPv4 and IPv6', async () => {
  const urls = [];
  const fetch = async (url, init) => { urls.push([url, init.credentials]); return reply(null, 404); };
  const results = await shodan.lookupAll(['3.80.12.4', '2600:1f18:0:0::1'], { fetch });
  assert.deepEqual(urls, [
    ['https://internetdb.shodan.io/3.80.12.4', 'omit'],
    ['https://internetdb.shodan.io/2600%3A1f18%3A%3A1', 'omit'],
  ]);
  assert.equal(results.get('3.80.12.4').status, STATUS.NO_DATA);
});

test('lookupAll runs two at a time by default', async () => {
  let active = 0;
  let peak = 0;
  const fetch = async () => { active++; peak = Math.max(peak, active); await tick(); active--; return reply({ ports: [] }); };
  const ips = Array.from({ length: 10 }, (_, i) => `3.80.0.${i}`);
  const results = await shodan.lookupAll(ips, { fetch });
  assert.equal(peak, 2);
  assert.equal(results.size, 10);
});

test('lookupAll turns timeouts and network errors into Lookup failed', async () => {
  const fetch = async (url) => {
    if (url.endsWith('.1')) return new Promise(() => {});
    if (url.endsWith('.2')) throw new TypeError('Failed to fetch');
    return reply({ ports: [22] });
  };
  const results = await shodan.lookupAll(['3.80.0.1', '3.80.0.2', '3.80.0.3'], { fetch, timeoutMs: 20 });
  assert.equal(results.get('3.80.0.1').detail, 'Timed out');
  assert.equal(results.get('3.80.0.2').detail, 'Network error');
  assert.equal(results.get('3.80.0.3').status, STATUS.OPEN_PORTS);
});

test('lookupAll stops on abort and leaves unfinished addresses out', async () => {
  const controller = new AbortController();
  let calls = 0;
  const fetch = async (url, init) => {
    calls++;
    if (calls === 2) controller.abort();
    await tick();
    if (init.signal.aborted) throw new Error('aborted');
    return reply(null, 404);
  };
  const ips = Array.from({ length: 10 }, (_, i) => `3.80.0.${i}`);
  const results = await shodan.lookupAll(ips, { fetch, signal: controller.signal });
  assert.ok(calls <= 3, `made ${calls} calls`);
  assert.ok(results.size < 2);
});
