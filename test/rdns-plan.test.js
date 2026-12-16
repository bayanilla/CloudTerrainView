const test = require('node:test');
const assert = require('node:assert/strict');
const aws = require('../src/aws');
const { parse } = require('../src/input');
const { plan, expand, count } = require('../src/rdns-plan');
const fixture = require('./fixtures/ip-ranges.sample.json');

const data = aws.load(fixture);
const rowsFor = (text) => aws.match(parse(text).entries, data, ['east', 'west', 'gov']);

test('plan looks up matched single IPs and never No match rows', () => {
  const rows = rowsFor('3.80.12.4 8.8.8.8 15.200.1.10');
  const p = plan(rows);
  assert.deepEqual(p.ips, ['3.80.12.4', '15.200.1.10']);
  assert.deepEqual(p.perRow, [['3.80.12.4'], null, ['15.200.1.10']]);
});

test('plan expands only the part of a block inside the AWS prefix', () => {
  // 3.79.255.250-3.80.0.5 straddles the start of 3.80.0.0/12
  const p = plan(rowsFor('3.79.255.250-3.80.0.5'));
  assert.deepEqual(p.ips, ['3.80.0.0', '3.80.0.1', '3.80.0.2', '3.80.0.3', '3.80.0.4', '3.80.0.5']);
});

test('plan skips blocks larger than /24 and counts them', () => {
  // 52.94.0.0/16 overlaps 52.94.0.0/22 (too big) and 52.94.4.0/24 (fits)
  const rows = rowsFor('52.94.0.0/16');
  const p = plan(rows);
  assert.equal(p.skipped.tooLarge, 1);
  assert.equal(p.ips.length, 256);
  assert.equal(p.ips[0], '52.94.4.0');
  assert.match(p.perRow.find((x) => typeof x === 'string'), /larger than \/24/);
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

test('plan passes single IPv6 addresses through and skips IPv6 blocks', () => {
  const rows = [
    { input: '2600:1f18::1', match: 'Inside AWS range', awsPrefix: '2600:1f18::/36' },
    { input: '2600:1f18::/40', match: 'Inside AWS range', awsPrefix: '2600:1f18::/36' },
  ];
  const p = plan(rows);
  assert.deepEqual(p.ips, ['2600:1f18::1']);
  assert.equal(p.skipped.tooLarge, 1);
});

test('expand gives one flat row per IP and labels everything else', () => {
  const rows = rowsFor('3.80.12.4-3.80.12.5 8.8.8.8 52.94.0.0/22');
  const p = plan(rows);
  const results = new Map([
    ['3.80.12.4', { hostname: 'ec2-3-80-12-4.compute-1.amazonaws.com', type: 'Generic EC2 hostname' }],
  ]); // 3.80.12.5 never finished
  const out = expand(rows, p, results);
  assert.deepEqual(out.map((r) => [r.input, r.ip, r.ptr, r.hostType]), [
    ['3.80.12.4-3.80.12.5', '3.80.12.4', 'ec2-3-80-12-4.compute-1.amazonaws.com', 'Generic EC2 hostname'],
    ['3.80.12.4-3.80.12.5', '3.80.12.5', '', 'Not looked up: stopped'],
    ['8.8.8.8', '', '', ''],
    ['52.94.0.0/22', '', '', 'Not looked up: block larger than /24'],
  ]);
  assert.equal(out[0].region, 'us-east-1'); // AWS columns carried onto each IP row
});

test('count tallies results by hostname type', () => {
  const results = new Map([
    ['a', { type: 'Generic EC2 hostname' }], ['b', { type: 'Generic EC2 hostname' }], ['c', { type: 'No PTR' }],
  ]);
  assert.deepEqual(count(results), { 'Generic EC2 hostname': 2, 'No PTR': 1 });
});
