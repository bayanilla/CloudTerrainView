const test = require('node:test');
const assert = require('node:assert/strict');
const providers = require('../src/providers');
const ranges = require('../src/ranges');
const { parse } = require('../src/input');

const aws = providers.parseAws(require('./fixtures/ip-ranges.sample.json'));
const azure = providers.parseAzure(require('./fixtures/azure-servicetags.sample.json'), 'ServiceTags_Public_20261214.json');
const azureGov = providers.parseAzure(require('./fixtures/azure-gov-servicetags.sample.json'), 'ServiceTags_AzureGovernment_20261214.json');
const gcp = providers.parseGcp(require('./fixtures/gcp-cloud.sample.json'));
const index = ranges.build([aws, azure, azureGov, gcp]);
const awsOnly = ranges.build([aws]);
const run = (text, opts, idx = index) => ranges.match(parse(text).entries, idx, opts);

// ---- Providers --------------------------------------------------------

test('AWS: every region is kept, with the published date', () => {
  const regions = new Set(aws.prefixes.map((p) => p.region));
  assert.deepEqual([...regions].sort(), ['GLOBAL', 'eu-west-1', 'us-east-1', 'us-gov-west-1', 'us-west-2']);
  assert.equal(aws.published, '2026-12-16 12:00 UTC');
  assert.equal(aws.cloud, 'AWS');
});

test('AWS: duplicate service rows merge and the AMAZON umbrella hides', () => {
  assert.deepEqual(aws.prefixes.find((x) => x.prefix === '3.80.0.0/12').services, ['EC2']);
  assert.deepEqual(aws.prefixes.find((x) => x.prefix === '52.94.0.0/22').services, ['AMAZON']);
  assert.deepEqual(aws.prefixes.find((x) => x.prefix === '52.94.4.0/24').services, ['DYNAMODB']);
});

test('parsers reject files from somewhere else', () => {
  assert.throws(() => providers.parseAws({ hello: 'world' }), /ip-ranges\.json/);
  assert.throws(() => providers.parseAzure({ prefixes: [] }), /service tags/);
  assert.throws(() => providers.parseGcp({ prefixes: [{ ip_prefix: '1.2.3.0/24' }] }), /cloud\.json/);
  assert.throws(() => providers.detect({ hello: 'world' }), /AWS.*Azure.*Google/);
});

test('detect recognises each provider file', () => {
  assert.equal(providers.detect(require('./fixtures/ip-ranges.sample.json')).cloud, 'AWS');
  assert.equal(providers.detect(require('./fixtures/azure-servicetags.sample.json'), 'x.json').cloud, 'Azure');
  assert.equal(providers.detect(require('./fixtures/azure-gov-servicetags.sample.json'), 'x.json').cloud, 'Azure Government');
  assert.equal(providers.detect(require('./fixtures/gcp-cloud.sample.json')).cloud, 'Google Cloud');
});

test('Azure: regional tags give the region, service tags the service, global-only prefixes are global', () => {
  const byPrefix = (p) => azure.prefixes.filter((x) => x.prefix === p);
  assert.deepEqual(byPrefix('20.42.0.0/17').map((x) => [x.region, x.services]), [['eastus', ['AzureStorage']]]);
  assert.deepEqual(byPrefix('20.50.0.0/18').map((x) => [x.region, x.services]), [['westeurope', ['AzureCloud']]]);
  assert.deepEqual(byPrefix('40.80.0.0/16').map((x) => [x.region, x.services]), [['global', ['AzureFrontDoor']]]);
  assert.equal(azure.published, '2026-12-14');
});

test('Google Cloud: scopes become regions, with the creation time', () => {
  assert.deepEqual(gcp.prefixes.map((p) => p.region), ['us-east1', 'us-east4', 'europe-west2', 'us-east1']);
  assert.equal(gcp.published, '2026-12-18 23:15 UTC');
});

test('regions fall into geographic groups, government apart', () => {
  const g = providers.groupOf;
  assert.equal(g('aws', 'us-east-1'), 'us');
  assert.equal(g('aws', 'us-gov-west-1'), 'usgov');
  assert.equal(g('aws', 'eu-west-1'), 'europe');
  assert.equal(g('aws', 'eusc-de-east-1'), 'europe');
  assert.equal(g('aws', 'ap-southeast-2'), 'apac');
  assert.equal(g('aws', 'ca-central-1'), 'americas');
  assert.equal(g('aws', 'il-central-1'), 'mea');
  assert.equal(g('aws', 'GLOBAL'), 'global');
  assert.equal(g('azure', 'eastus2'), 'us');
  assert.equal(g('azure', 'centraluseuap'), 'us');
  assert.equal(g('azure', 'usgovvirginia'), 'usgov');
  assert.equal(g('azure', 'usdodeast'), 'usgov');
  assert.equal(g('azure', 'westeurope'), 'europe');
  assert.equal(g('azure', 'uksouth'), 'europe');
  assert.equal(g('azure', 'australiaeast'), 'apac');
  assert.equal(g('azure', 'southeastasia'), 'apac');
  assert.equal(g('azure', 'uaenorth'), 'mea');
  assert.equal(g('azure', 'brazilsouth'), 'americas');
  assert.equal(g('azure', 'southeastus5'), 'us');
  assert.equal(g('azure', 'northeastus5'), 'us');
  assert.equal(g('azure', 'usstagee'), 'us');
  assert.equal(g('azure', 'southfrance'), 'europe');
  assert.equal(g('azure', 'centralfrance'), 'europe');
  assert.equal(g('azure', 'australiacentral'), 'apac');
  assert.equal(g('azure', 'global'), 'global');
  assert.equal(g('gcp', 'us-east4'), 'us');
  assert.equal(g('gcp', 'northamerica-northeast1'), 'americas');
  assert.equal(g('gcp', 'europe-west2'), 'europe');
  assert.equal(g('gcp', 'asia-south1'), 'apac');
  assert.equal(g('gcp', 'me-west1'), 'mea');
});

test('compact and expand round-trip a list', () => {
  for (const list of [aws, azure, gcp]) assert.deepEqual(providers.expand(providers.compact(list)), list);
});

// ---- Matching --------------------------------------------------------

test('match tags cloud, region, service and border group', () => {
  const [row] = run('3.80.1.5');
  assert.equal(row.match, 'Inside cloud range');
  assert.equal(row.cloud, 'AWS');
  assert.equal(row.cloudPrefix, '3.80.0.0/12');
  assert.equal(row.region, 'us-east-1');
  assert.equal(row.regionName, 'US East (N. Virginia)');
  assert.equal(row.services, 'EC2');
  assert.equal(row.group, 'us');
});

test('match finds every cloud', () => {
  assert.deepEqual(run('20.42.1.1 34.23.9.9 52.127.0.5 52.126.1.1 2600:1900:4000::1').map((r) => [r.cloud, r.region]), [
    ['Azure', 'eastus'], ['Google Cloud', 'us-east1'], ['Azure Government', 'usgovvirginia'],
    ['Azure Government', 'usdodeast'], ['Google Cloud', 'us-east1'],
  ]);
});

test('match finds GovCloud and local-zone border groups', () => {
  assert.equal(run('15.200.0.10')[0].regionName, 'GovCloud (US-West)');
  assert.equal(run('15.181.0.9')[0].borderGroup, 'us-west-2-lax-1');
});

test('every AWS region is in, not only the US', () => {
  assert.equal(run('13.248.0.1')[0].region, 'eu-west-1');
  assert.equal(run('13.248.0.1')[0].regionName, 'Europe (Ireland)');
  assert.equal(run('99.77.0.1')[0].region, 'GLOBAL');
});

test('a client block can be partly in a cloud range, and overlap several', () => {
  assert.equal(run('3.0.0.0/8')[0].match, 'Partly in cloud range');
  assert.ok(run('52.94.0.0/16').length >= 2);
});

test('nested prefixes both match, widest first', () => {
  const idx = ranges.build([{ cloud: 'AWS', provider: 'aws', published: '', source: '', prefixes: [
    { prefix: '10.0.0.0/8', region: 'us-east-1', borderGroup: 'us-east-1', services: ['AMAZON'] },
    { prefix: '10.1.0.0/16', region: 'us-east-1', borderGroup: 'us-east-1', services: ['EC2'] },
    { prefix: '10.1.2.0/24', region: 'us-east-1', borderGroup: 'us-east-1', services: ['S3'] },
  ] }]);
  assert.deepEqual(run('10.1.2.3', {}, idx).map((r) => r.cloudPrefix), ['10.0.0.0/8', '10.1.0.0/16', '10.1.2.0/24']);
  assert.deepEqual(run('10.1.0.0/15', {}, idx).map((r) => [r.cloudPrefix, r.match]),
    [['10.0.0.0/8', 'Inside cloud range'], ['10.1.0.0/16', 'Partly in cloud range'], ['10.1.2.0/24', 'Partly in cloud range']]);
  assert.equal(run('10.255.255.255', {}, idx).length, 1);
  assert.equal(run('11.0.0.0', {}, idx)[0].match, 'No match');
});

test('non-cloud addresses come back as No match', () => {
  assert.equal(run('8.8.8.8')[0].match, 'No match');
  assert.equal(run('8.8.8.8')[0].inCloud, false);
});

test('cloud and region switches narrow the match', () => {
  assert.equal(run('3.80.1.5', { groups: ['usgov'] })[0].match, 'No match');
  assert.equal(run('15.200.0.10', { groups: ['usgov'] })[0].match, 'Inside cloud range');
  assert.equal(run('52.127.0.5', { groups: ['usgov'] })[0].cloud, 'Azure Government');
  assert.equal(run('13.248.0.1', { groups: ['us', 'usgov'] })[0].match, 'No match');
  assert.equal(run('20.42.1.1', { providers: ['aws', 'gcp'] })[0].match, 'No match');
  assert.equal(run('20.42.1.1', { providers: ['azure'] })[0].cloud, 'Azure');
});

test('IPv6 entries match IPv6 prefixes', () => {
  const [{ inCloud, overlap, range, ...row }] = run('2600:1f18:abcd:12::5', {}, awsOnly);
  assert.equal(inCloud, true);
  assert.equal(overlap.start, overlap.end);
  assert.equal(range.start, overlap.start);
  assert.deepEqual(row, {
    input: '2600:1f18:abcd:12::5',
    addresses: 1,
    match: 'Inside cloud range',
    cloud: 'AWS',
    provider: 'aws',
    group: 'us',
    cloudPrefix: '2600:1f18:abcd::/48',
    region: 'us-east-1',
    regionName: 'US East (N. Virginia)',
    borderGroup: 'us-east-1',
    services: 'EC2',
  });
  assert.equal(run('2600:1f12:feed::/64')[0].regionName, 'GovCloud (US-West)');
  assert.equal(run('2600:1f12:feed::/64')[0].addresses, '2^64');
  assert.equal(run('2600:1f18::/32')[0].match, 'Partly in cloud range');
  assert.equal(run('2a05:d018:beef::1', { groups: ['us', 'usgov'] })[0].match, 'No match');
});

test('families never cross-match', () => {
  assert.equal(run('::3.80.1.5')[0].match, 'No match');
  assert.equal(run('::ffff:3.80.1.5')[0].match, 'No match');
});

test('mixed IPv4 and IPv6 paste matches each against its own family', () => {
  const rows = run('3.80.1.5\n2600:1f18:abcd::1\n8.8.8.8\n2001:db8::1');
  assert.deepEqual(rows.map((r) => [r.input, r.region || 'none']),
    [['3.80.1.5', 'us-east-1'], ['2600:1f18:abcd::1', 'us-east-1'], ['8.8.8.8', 'none'], ['2001:db8::1', 'none']]);
});

test('rows flag cloud hits and carry the overlapping part as a range', () => {
  const [hit] = run('3.79.255.250-3.80.0.5'); // straddles the start of 3.80.0.0/12
  assert.equal(hit.inCloud, true);
  assert.equal(hit.overlap.end - hit.overlap.start + 1n, 6n);
  const [miss] = run('8.8.8.8');
  assert.equal(miss.overlap, null);
  assert.equal(miss.range.start, miss.range.end);
});

test('matching agrees with a plain scan on the bundled lists', () => {
  global.CTV = undefined;
  const vm = require('node:vm');
  const sandbox = {};
  vm.runInNewContext(require('node:fs').readFileSync(require('node:path').join(__dirname, '..', 'data', 'ranges.js'), 'utf8'), sandbox);
  const lists = sandbox.CTV.bundled.lists.map(providers.expand);
  const idx = ranges.build(lists);
  const ip = require('../src/ip');
  const all = [...idx[4].prefixes, ...idx[6].prefixes];
  // A spread of addresses inside and around real prefixes, plus some blocks.
  const sample = [];
  for (let i = 0; i < all.length; i += Math.max(1, Math.floor(all.length / 300))) {
    const p = all[i];
    sample.push(ip.format(p.family, p.start), ip.format(p.family, p.end + 1n), ip.format(p.family, p.start === 0n ? 0n : p.start - 1n));
  }
  sample.push('3.0.0.0/8', '52.0.0.0/10', '2600:1f00::/24');
  const entries = parse(sample.join('\n')).entries;
  const fast = ranges.match(entries, idx);
  const slow = [];
  for (const e of entries) {
    const hits = all.filter((p) => ip.relation(e, p)).sort(ip.compare);
    if (!hits.length) slow.push([e.input, '']);
    for (const p of hits) slow.push([e.input, p.prefix + ' ' + p.cloud + ' ' + p.region]);
  }
  const key = (rows) => rows.map((r) => (Array.isArray(r) ? r.join('|') : `${r.input}|${r.cloudPrefix ? r.cloudPrefix + ' ' + r.cloud + ' ' + r.region : ''}`)).sort();
  assert.deepEqual(key(fast), key(slow));
});

test('large pastes match quickly', () => {
  const vm = require('node:vm');
  const sandbox = {};
  vm.runInNewContext(require('node:fs').readFileSync(require('node:path').join(__dirname, '..', 'data', 'ranges.js'), 'utf8'), sandbox);
  const idx = ranges.build(sandbox.CTV.bundled.lists.map(providers.expand));
  const lines = [];
  let x;
  for (let i = 0; i < 50000; i++) {
    x = Math.floor(Math.random() * 2 ** 32);
    lines.push([x >>> 24, (x >>> 16) & 255, (x >>> 8) & 255, x & 255].join('.'));
  }
  const entries = parse(lines.join('\n')).entries;
  const t = Date.now();
  const rows = ranges.match(entries, idx);
  const ms = Date.now() - t;
  assert.ok(rows.length >= entries.length);
  assert.ok(ms < 5000, `50,000 addresses took ${ms} ms`);
});
