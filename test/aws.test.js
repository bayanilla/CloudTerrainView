const test = require('node:test');
const assert = require('node:assert/strict');
const aws = require('../src/aws');
const { parse } = require('../src/input');
const fixture = require('./fixtures/ip-ranges.sample.json');

const data = aws.load(fixture);
const ALL = ['east', 'west', 'gov'];
const run = (text, groups = ALL) => aws.match(parse(text).entries, data, groups);

test('load keeps only US East, US West and GovCloud', () => {
  const regions = new Set(data.prefixes.map((p) => p.region));
  assert.deepEqual([...regions].sort(), ['us-east-1', 'us-gov-west-1', 'us-west-2']);
  assert.equal(data.syncToken, '1765900000');
});

test('load merges duplicate service rows and hides the AMAZON umbrella', () => {
  const p = data.prefixes.find((x) => x.prefix === '3.80.0.0/12');
  assert.deepEqual(p.services, ['EC2']);
  const amazonOnly = data.prefixes.find((x) => x.prefix === '52.94.0.0/22');
  assert.deepEqual(amazonOnly.services, ['AMAZON']);
});

test('load rejects files that are not ip-ranges.json', () => {
  assert.throws(() => aws.load({ hello: 'world' }), /ip-ranges\.json/);
});

test('match tags region, service and border group', () => {
  const [row] = run('3.80.1.5');
  assert.equal(row.match, 'Inside AWS range');
  assert.equal(row.awsPrefix, '3.80.0.0/12');
  assert.equal(row.region, 'us-east-1');
  assert.equal(row.regionName, 'US East (N. Virginia)');
  assert.equal(row.services, 'EC2');
});

test('match finds GovCloud and local-zone border groups', () => {
  assert.equal(run('15.200.0.10')[0].regionName, 'GovCloud (US-West)');
  assert.equal(run('15.181.0.9')[0].borderGroup, 'us-west-2-lax-1');
});

test('a client block can be partly in AWS', () => {
  const [row] = run('3.0.0.0/8');
  assert.equal(row.match, 'Partly in AWS range');
});

test('a client block can overlap several AWS prefixes', () => {
  const rows = run('52.94.0.0/16');
  assert.ok(rows.length >= 2);
});

test('non-AWS and out-of-scope addresses come back as No match', () => {
  assert.equal(run('8.8.8.8')[0].match, 'No match');
  assert.equal(run('13.248.0.1')[0].match, 'No match'); // eu-west-1, filtered out
});

test('region switches narrow the match', () => {
  assert.equal(run('3.80.1.5', ['west', 'gov'])[0].match, 'No match');
  assert.equal(run('15.200.0.10', ['gov'])[0].match, 'Inside AWS range');
});

test('load reads ipv6_prefixes with the same region filter and service merge', () => {
  const v6 = data.prefixes.filter((p) => p.family === 6);
  assert.deepEqual(v6.map((p) => [p.prefix, p.region]),
    [['2600:1f12:feed::/48', 'us-gov-west-1'], ['2600:1f18:abcd::/48', 'us-east-1']]);
  assert.deepEqual(v6[1].services, ['EC2']);
});

test('IPv6 entries match IPv6 prefixes', () => {
  const [{ inAws, overlap, ...row }] = run('2600:1f18:abcd:12::5');
  assert.equal(inAws, true);
  assert.equal(overlap.start, overlap.end);
  assert.deepEqual(row, {
    input: '2600:1f18:abcd:12::5',
    addresses: 1,
    match: 'Inside AWS range',
    awsPrefix: '2600:1f18:abcd::/48',
    region: 'us-east-1',
    regionName: 'US East (N. Virginia)',
    borderGroup: 'us-east-1',
    services: 'EC2',
  });
  assert.equal(run('2600:1f12:feed::/64')[0].regionName, 'GovCloud (US-West)');
  assert.equal(run('2600:1f12:feed::/64')[0].addresses, '2^64');
  assert.equal(run('2600:1f18::/32')[0].match, 'Partly in AWS range');
  assert.equal(run('2a05:d018:beef::1')[0].match, 'No match'); // eu-west-1, filtered out
  assert.equal(run('2600:1f12:feed::1', ['east'])[0].match, 'No match');
});

test('families never cross-match', () => {
  // Same low 32 bits as 3.80.1.5, but IPv6.
  assert.equal(run('::3.80.1.5')[0].match, 'No match');
  assert.equal(run('::ffff:3.80.1.5')[0].match, 'No match');
});

test('mixed IPv4 and IPv6 paste matches each against its own family', () => {
  const rows = run('3.80.1.5\n2600:1f18:abcd::1\n8.8.8.8\n2001:db8::1');
  assert.deepEqual(rows.map((r) => [r.input, r.region || 'none']),
    [['3.80.1.5', 'us-east-1'], ['2600:1f18:abcd::1', 'us-east-1'], ['8.8.8.8', 'none'], ['2001:db8::1', 'none']]);
});

test('rows flag AWS hits and carry the overlapping part as a range', () => {
  const [hit] = run('3.79.255.250-3.80.0.5'); // straddles the start of 3.80.0.0/12
  assert.equal(hit.inAws, true);
  assert.equal(hit.overlap.end - hit.overlap.start + 1n, 6n);
  const [miss] = run('8.8.8.8');
  assert.equal(miss.inAws, false);
  assert.equal(miss.overlap, null);
});
