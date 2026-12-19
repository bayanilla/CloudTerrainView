const test = require('node:test');
const assert = require('node:assert/strict');
const providers = require('../src/providers');
const ranges = require('../src/ranges');
const { parse } = require('../src/input');
const { plan, expand, count } = require('../src/rdns-plan');
const rdns = require('../src/rdns');
const shodan = require('../src/shodan');
const fixture = require('./fixtures/ip-ranges.sample.json');

const data = ranges.build([providers.parseAws(fixture)]);
const rowsFor = (text) => ranges.match(parse(text).entries, data, { groups: ['us', 'usgov'] });

test('plan looks up matched single IPs and never No match rows', () => {
  const rows = rowsFor('3.80.12.4 8.8.8.8 15.200.1.10');
  const p = plan(rows);
  assert.deepEqual(p.ips, ['3.80.12.4', '15.200.1.10']);
  assert.deepEqual(p.perRow, [['3.80.12.4'], null, ['15.200.1.10']]);
});

test('plan expands only the part of a block inside the cloud prefix', () => {
  // 3.79.255.250-3.80.0.5 straddles the start of 3.80.0.0/12
  const p = plan(rowsFor('3.79.255.250-3.80.0.5'));
  assert.deepEqual(p.ips, ['3.80.0.0', '3.80.0.1', '3.80.0.2', '3.80.0.3', '3.80.0.4', '3.80.0.5']);
});

test('plan skips blocks of more than 256 addresses and counts them', () => {
  // 52.94.0.0/16 overlaps 52.94.0.0/22 (too big) and 52.94.4.0/24 (fits)
  const rows = rowsFor('52.94.0.0/16');
  const p = plan(rows);
  assert.equal(p.skipped.tooLarge, 1);
  assert.equal(p.ips.length, 256);
  assert.equal(p.ips[0], '52.94.4.0');
  assert.match(p.perRow.find((x) => typeof x === 'string'), /more than 256 addresses/);
});

test('plan stops adding blocks at the lookup cap and counts the rest', () => {
  const rows = rowsFor('3.80.1.0/24 3.80.2.0/24 3.80.3.0/24 3.80.4.4');
  const p = plan(rows, { maxLookups: 600, maxBlockSize: 256 });
  assert.equal(p.ips.length, 513); // two /24s, then the single IP still fits
  assert.equal(p.skipped.overCap, 1);
  assert.match(p.perRow[2], /over the 600 lookup limit/);
  assert.deepEqual(p.perRow[3], ['3.80.4.4']);
});

test('plan never looks up the same IP twice', () => {
  const rows = rowsFor('3.80.1.0/30 3.80.1.1-3.80.1.6');
  assert.equal(plan(rows).ips.length, 7);
});

test('plan expands IPv6 the same way: singles, ranges and small CIDRs', () => {
  const p = plan(rowsFor('2600:1f18:abcd::1 2600:1f18:abcd::a-2600:1f18:abcd::c 2600:1f18:abcd::/126 2600:1f18:abcd::/64'));
  assert.deepEqual(p.ips, ['2600:1f18:abcd::1', '2600:1f18:abcd::a', '2600:1f18:abcd::b', '2600:1f18:abcd::c', '2600:1f18:abcd::', '2600:1f18:abcd::2', '2600:1f18:abcd::3']);
  assert.equal(p.skipped.tooLarge, 1); // the /64
  assert.match(p.perRow[3], /more than 256 addresses/);
});

test('plan takes a /120 (256 addresses) but not a /119', () => {
  assert.equal(plan(rowsFor('2600:1f18:abcd::/120')).ips.length, 256);
  assert.equal(plan(rowsFor('2600:1f18:abcd::/119')).skipped.tooLarge, 1);
});

test('expand gives one flat row per IP and labels everything else', () => {
  const rows = rowsFor('3.80.12.4-3.80.12.5 8.8.8.8 52.94.0.0/22');
  const p = plan(rows);
  const results = new Map([
    ['3.80.12.4', { hostname: 'ec2-3-80-12-4.compute-1.amazonaws.com', type: 'Generic EC2 hostname' }],
  ]); // 3.80.12.5 never finished
  const out = expand(rows, p, [{ results, fields: rdns.fields }]);
  assert.deepEqual(out.map((r) => [r.input, r.ip, r.ptr, r.hostType]), [
    ['3.80.12.4-3.80.12.5', '3.80.12.4', 'ec2-3-80-12-4.compute-1.amazonaws.com', 'Generic EC2 hostname'],
    ['3.80.12.4-3.80.12.5', '3.80.12.5', '', 'Not looked up: stopped'],
    ['8.8.8.8', '', '', ''],
    ['52.94.0.0/22', '', '', 'Not looked up: more than 256 addresses'],
  ]);
  assert.equal(out[0].region, 'us-east-1'); // AWS columns carried onto each IP row
});

test('expand merges reverse DNS and Shodan columns on the same IP row', () => {
  const rows = rowsFor('3.80.12.4-3.80.12.5 8.8.8.8 52.94.0.0/22');
  const p = plan(rows);
  const ptr = new Map([['3.80.12.4', { hostname: 'vpn.example.com', type: 'Custom hostname' }]]);
  const sh = new Map([
    ['3.80.12.4', shodan.parseReply(200, { ports: [443, 22], vulns: ['CVE-2023-1'], tags: ['cloud'], hostnames: [] })],
    ['3.80.12.5', shodan.parseReply(404, { detail: 'No information available' })],
  ]);
  const out = expand(rows, p, [{ results: ptr, fields: rdns.fields }, { results: sh, fields: shodan.fields }]);
  assert.deepEqual(out.map((r) => [r.ip, r.ptr, r.hostType, r.shodan, r.ports, r.cves]), [
    ['3.80.12.4', 'vpn.example.com', 'Custom hostname', 'Open ports', '22 443', 'CVE-2023-1'],
    ['3.80.12.5', '', 'Not looked up: stopped', 'Not in Shodan', '', ''],
    ['', '', '', '', '', ''],
    ['', '', 'Not looked up: more than 256 addresses', 'Not looked up: more than 256 addresses', '', ''],
  ]);
});

test('expand with only Shodan adds no reverse DNS columns', () => {
  const rows = rowsFor('3.80.12.4');
  const out = expand(rows, plan(rows), [{ results: new Map(), fields: shodan.fields }]);
  assert.equal(out[0].ip, '3.80.12.4');
  assert.equal(out[0].shodan, 'Not looked up: stopped');
  assert.ok(!('ptr' in out[0]));
});

test('count tallies results by hostname type', () => {
  const results = new Map([
    ['a', { type: 'Generic EC2 hostname' }], ['b', { type: 'Generic EC2 hostname' }], ['c', { type: 'No PTR' }],
  ]);
  assert.deepEqual(count(results), { 'Generic EC2 hostname': 2, 'No PTR': 1 });
});

test("scope 'all' also looks up addresses outside the clouds", () => {
  const rows = rowsFor('3.80.12.4 8.8.8.8 192.0.2.0/30 198.51.100.0/23');
  const p = plan(rows, undefined, 'all');
  assert.deepEqual(p.ips, ['3.80.12.4', '8.8.8.8', '192.0.2.0', '192.0.2.1', '192.0.2.2', '192.0.2.3']);
  assert.match(p.perRow[3], /more than 256 addresses/);
  assert.deepEqual(plan(rows).ips, ['3.80.12.4']);
});
