const test = require('node:test');
const assert = require('node:assert/strict');
const rdns = require('../src/rdns');

const { TYPES } = rdns;

// ---- Reverse names ----------------------------------------------------

test('reverseName builds in-addr.arpa names for IPv4', () => {
  assert.equal(rdns.reverseName('3.80.12.4'), '4.12.80.3.in-addr.arpa');
  assert.equal(rdns.reverseName(' 15.200.1.10 '), '10.1.200.15.in-addr.arpa');
  assert.equal(rdns.reverseName('10.0.0.256'), null);
  assert.equal(rdns.reverseName('not an ip'), null);
  assert.equal(rdns.reverseName(''), null);
});

test('reverseName builds ip6.arpa names for IPv6', () => {
  assert.equal(rdns.reverseName('2600:1f18::1'),
    '1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.1.f.1.0.0.6.2.ip6.arpa');
  assert.equal(rdns.reverseName('::1'), '1' + '.0'.repeat(31) + '.ip6.arpa');
  assert.equal(rdns.reverseName('::ffff:1.2.3.4'), rdns.reverseName('0:0:0:0:0:ffff:102:304'));
  assert.equal(rdns.reverseName('1:2:3:4:5:6:7'), null);
  assert.equal(rdns.reverseName('1::2::3'), null);
  assert.equal(rdns.reverseName('12345::1'), null);
});

// ---- Classification ---------------------------------------------------

test('classify spots AWS default EC2 hostnames in every in-scope region', () => {
  for (const name of [
    'ec2-3-80-12-4.compute-1.amazonaws.com',
    'ec2-18-216-1-2.us-east-2.compute.amazonaws.com',
    'ec2-54-183-9-9.us-west-1.compute.amazonaws.com',
    'ec2-44-230-1-200.us-west-2.compute.amazonaws.com',
    'ec2-15-200-1-10.us-gov-west-1.compute.amazonaws.com',
    'ec2-18-252-0-1.us-gov-east-1.compute.amazonaws.com',
    'EC2-3-80-12-4.Compute-1.AmazonAWS.com.', // case and trailing dot
  ]) assert.equal(rdns.classify(name), TYPES.GENERIC_EC2, name);
});

test('classify spots Google Cloud default names', () => {
  assert.equal(rdns.classify('4.3.2.1.bc.googleusercontent.com'), TYPES.GENERIC_GCE);
  assert.equal(rdns.classify('x.4.3.2.1.bc.googleusercontent.com'), TYPES.PROVIDER);
});

test('classify separates other provider names, custom names and empty', () => {
  assert.equal(rdns.classify('server-13-32-1-1.iad89.r.cloudfront.net'), TYPES.PROVIDER);
  assert.equal(rdns.classify('s3-1-w.amazonaws.com'), TYPES.PROVIDER);
  assert.equal(rdns.classify('myapp.eastus.cloudapp.azure.com'), TYPES.PROVIDER);
  assert.equal(rdns.classify('portal.usgovcloudapp.net'), TYPES.PROVIDER);
  assert.equal(rdns.classify('mail.agency.gov'), TYPES.CUSTOM);
  assert.equal(rdns.classify('vpn.example.com'), TYPES.CUSTOM);
  assert.equal(rdns.classify('ec2-3-80-12-4.compute-1.amazonaws.com.evil.example'), TYPES.CUSTOM);
  assert.equal(rdns.classify(''), TYPES.NO_PTR);
  assert.equal(rdns.classify(null), TYPES.NO_PTR);
});

// ---- DoH replies ------------------------------------------------------

const answer = (...data) => ({ Status: 0, Answer: data.map((d) => ({ name: 'x.in-addr.arpa.', type: 12, TTL: 300, data: d })) });

test('parseAnswer reads PTR data and strips the trailing dot', () => {
  assert.deepEqual(rdns.parseAnswer(answer('ec2-3-80-12-4.compute-1.amazonaws.com.')),
    { hostname: 'ec2-3-80-12-4.compute-1.amazonaws.com', type: TYPES.GENERIC_EC2 });
  assert.deepEqual(rdns.parseAnswer(answer('vpn.example.com.')), { hostname: 'vpn.example.com', type: TYPES.CUSTOM });
});

test('parseAnswer with several PTRs keeps all and ranks generic EC2 first', () => {
  const r = rdns.parseAnswer(answer('www.example.com.', 'ec2-3-80-12-4.compute-1.amazonaws.com.', 'www.example.com.'));
  assert.equal(r.hostname, 'www.example.com ec2-3-80-12-4.compute-1.amazonaws.com');
  assert.equal(r.type, TYPES.GENERIC_EC2);
});

test('parseAnswer: NXDOMAIN and missing Answer mean No PTR', () => {
  assert.deepEqual(rdns.parseAnswer({ Status: 3 }), { hostname: '', type: TYPES.NO_PTR });
  assert.deepEqual(rdns.parseAnswer({ Status: 0 }), { hostname: '', type: TYPES.NO_PTR });
  assert.equal(rdns.parseAnswer({ Status: 0, Answer: [{ type: 5, data: 'alias.example.' }] }).type, TYPES.NO_PTR);
});

test('parseAnswer: server errors and junk are failures with a reason', () => {
  assert.deepEqual(rdns.parseAnswer({ Status: 2 }), { hostname: '', type: TYPES.FAILED, detail: 'SERVFAIL' });
  assert.equal(rdns.parseAnswer(null).type, TYPES.FAILED);
  assert.equal(rdns.parseAnswer({ hello: 1 }).type, TYPES.FAILED);
});

// ---- Runner -----------------------------------------------------------

const reply = (json, status = 200) => ({ ok: status === 200, status, json: async () => json });
const tick = () => new Promise((r) => setTimeout(r, 1));

test('lookupAll queries the chosen resolver with the reverse name', async () => {
  const urls = [];
  const fetch = async (url, init) => { urls.push([url, init.headers.accept]); return reply({ Status: 3 }); };
  await rdns.lookupAll(['3.80.12.4'], { fetch });
  await rdns.lookupAll(['3.80.12.4'], { fetch, resolver: 'google' });
  assert.deepEqual(urls, [
    ['https://cloudflare-dns.com/dns-query?name=4.12.80.3.in-addr.arpa&type=PTR', 'application/dns-json'],
    ['https://dns.google/resolve?name=4.12.80.3.in-addr.arpa&type=PTR', undefined],
  ]);
  await assert.rejects(rdns.lookupAll(['3.80.12.4'], { fetch, resolver: 'nope' }), /Unknown resolver/);
});

test('lookupAll never runs more than `concurrency` requests at once', async () => {
  let active = 0;
  let peak = 0;
  const fetch = async () => {
    active++; peak = Math.max(peak, active);
    await tick();
    active--;
    return reply(answer('h.example.com.'));
  };
  const ips = Array.from({ length: 40 }, (_, i) => `3.80.0.${i}`);
  const progress = [];
  const results = await rdns.lookupAll(ips, { fetch, concurrency: 6, onProgress: (done, total) => progress.push([done, total]) });
  assert.equal(peak, 6);
  assert.equal(results.size, 40);
  assert.deepEqual(progress.at(-1), [40, 40]);
  assert.equal(progress.length, 40);
});

test('lookupAll turns timeouts, HTTP errors and network errors into Lookup failed', async () => {
  const fetch = async (url) => {
    if (url.includes('=1.0.80.3')) return new Promise(() => {}); // hangs forever
    if (url.includes('=2.0.80.3')) return reply(null, 429);
    if (url.includes('=3.0.80.3')) throw new TypeError('Failed to fetch');
    return reply(answer('ec2-3-80-0-4.compute-1.amazonaws.com.'));
  };
  const results = await rdns.lookupAll(['3.80.0.1', '3.80.0.2', '3.80.0.3', '3.80.0.4'], { fetch, timeoutMs: 20 });
  assert.deepEqual(results.get('3.80.0.1'), { hostname: '', type: TYPES.FAILED, detail: 'Timed out' });
  assert.equal(results.get('3.80.0.2').detail, 'HTTP 429');
  assert.equal(results.get('3.80.0.3').detail, 'Network error');
  assert.equal(results.get('3.80.0.4').type, TYPES.GENERIC_EC2);
});

test('lookupAll stops on abort and leaves unfinished addresses out', async () => {
  const controller = new AbortController();
  let calls = 0;
  const fetch = async (url, init) => {
    calls++;
    if (calls === 3) controller.abort();
    await tick();
    if (init.signal.aborted) throw new Error('aborted');
    return reply({ Status: 3 });
  };
  const ips = Array.from({ length: 20 }, (_, i) => `3.80.0.${i}`);
  const results = await rdns.lookupAll(ips, { fetch, concurrency: 2, signal: controller.signal });
  assert.ok(calls <= 4, `made ${calls} calls`);
  assert.ok(results.size < 3);
  for (const r of results.values()) assert.equal(r.type, TYPES.NO_PTR);
});

test('lookupAll with nothing to do', async () => {
  const results = await rdns.lookupAll([], { fetch: () => assert.fail('no fetch expected') });
  assert.equal(results.size, 0);
});
