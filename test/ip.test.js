const test = require('node:test');
const assert = require('node:assert/strict');
const ip = require('../src/ip');

const start = (text) => ip.parse(text).start;

test('IPv4 single addresses', () => {
  assert.deepEqual(ip.parse('0.0.0.0'), { family: 4, start: 0n, end: 0n });
  assert.equal(start('255.255.255.255'), 4294967295n);
  assert.equal(start('3.80.1.200'), (3n << 24n) + (80n << 16n) + (1n << 8n) + 200n);
  assert.equal(ip.parse('10.0.0.256'), null);
  assert.equal(ip.parse('10.0.0'), null);
});

test('IPv4 CIDRs normalise host bits', () => {
  const r = ip.parse('10.1.2.3/24');
  assert.equal(r.start, start('10.1.2.0'));
  assert.equal(r.end, start('10.1.2.255'));
  assert.equal(ip.count(ip.parse('0.0.0.0/0')), 2 ** 32);
});

test('IPv4 CIDRs reject bad prefixes', () => {
  for (const bad of ['10.0.0.0/33', '10.0.0.0/', '10.0.0.0/8/8', '10.0.0.0/abc']) assert.equal(ip.parse(bad), null, bad);
});

test('IPv4 dash ranges', () => {
  assert.equal(ip.count(ip.parse('10.0.0.1-10.0.0.20')), 20);
  assert.equal(ip.parse('10.0.0.20-10.0.0.1'), null);
});

test('IPv6 full and compressed forms agree', () => {
  const full = start('2600:1f18:0000:0000:0000:0000:0000:0001');
  assert.equal(start('2600:1f18::1'), full);
  assert.equal(start('2600:1F18:0:0:0:0:0:1'), full); // case-insensitive
  assert.equal(start('::'), 0n);
  assert.equal(start('::1'), 1n);
  assert.equal(start('2600::'), 0x2600n << 112n);
  assert.equal(start('ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff'), (1n << 128n) - 1n);
  assert.equal(ip.parse('::1').family, 6);
});

test('IPv6 with an IPv4 tail', () => {
  assert.equal(start('::ffff:1.2.3.4'), (0xffffn << 32n) + 0x01020304n);
  assert.equal(start('0:0:0:0:0:ffff:1.2.3.4'), start('::ffff:102:304'));
  assert.equal(ip.parse('::ffff:1.2.3.400'), null);
});

test('IPv6 CIDRs and dash ranges', () => {
  const r = ip.parse('2600:1f18:abcd:1234::99/48');
  assert.equal(r.start, start('2600:1f18:abcd::'));
  assert.equal(r.end, start('2600:1f18:abcd:ffff:ffff:ffff:ffff:ffff'));
  assert.equal(ip.count(ip.parse('::/0')), '2^128');
  assert.equal(ip.count(ip.parse('2600::1-2600::ff')), 255);
  assert.equal(ip.parse('2600::ff-2600::1'), null);
  assert.equal(ip.parse('10.0.0.1-2600::1'), null); // mixed families
});

test('invalid IPv6', () => {
  for (const bad of ['1::2::3', '1:2:3:4:5:6:7:8:9', '1:2:3:4:5:6:7', '12345::1', '2600::g', '2600::/129',
    '1:2:3:4:5:6:7::8:9', ':::1', '1.2.3.4::']) {
    assert.equal(ip.parse(bad), null, bad);
  }
  assert.ok(ip.parse('1:2:3:4:5:6:7::')); // :: standing in for one group is fine
});

test('count stays exact while safe, then shows a power of two or exact digits', () => {
  assert.equal(ip.count(ip.parse('2600::/76')), 2 ** 52);
  assert.equal(ip.count(ip.parse('2600::/64')), '2^64');
  assert.equal(ip.count(ip.parse('::-::ffff:ffff:ffff:ffff')), '2^64'); // power-of-two range, not a CIDR
  assert.equal(ip.count(ip.parse('::1-::ffff:ffff:ffff:ffff')), '18446744073709551615');
});

test('relation, including across families', () => {
  const aws4 = ip.parse('3.80.0.0/12');
  assert.equal(ip.relation(ip.parse('3.80.1.5'), aws4), 'inside');
  assert.equal(ip.relation(ip.parse('3.0.0.0/8'), aws4), 'partial');
  assert.equal(ip.relation(ip.parse('8.8.8.8'), aws4), null);
  const aws6 = ip.parse('2600:1f18::/32');
  assert.equal(ip.relation(ip.parse('2600:1f18::5'), aws6), 'inside');
  assert.equal(ip.relation(ip.parse('2600::/16'), aws6), 'partial');
  // ::3.80.1.5 has the same numeric value as 3.80.1.5 but is a different family.
  assert.equal(ip.relation(ip.parse('::3.80.1.5'), aws4), null);
});

test('compare sorts IPv4 first, then by start, wider blocks first', () => {
  const list = ['2600::/16', '3.80.0.0/16', '3.80.0.0/12', '::1'].map(ip.parse).sort(ip.compare);
  assert.deepEqual(list.map((r) => [r.family, ip.count(r)]), [[4, 2 ** 20], [4, 2 ** 16], [6, 1], [6, '2^112']]);
});

test('format writes canonical text for both families', () => {
  const one = (t) => ip.parse(t).start;
  assert.equal(ip.format(4, one('3.80.12.4')), '3.80.12.4');
  assert.equal(ip.format(6, one('2600:1f18:0:0:0:0:0:1')), '2600:1f18::1');
  assert.equal(ip.format(6, one('::')), '::');
  assert.equal(ip.format(6, one('2001:db8:0:1:0:0:0:1')), '2001:db8:0:1::1');
  assert.equal(ip.format(6, one('2001:db8:1:1:1:1:1:0')), '2001:db8:1:1:1:1:1:0'); // single zero group not compressed
});

test('overlap and addresses', () => {
  const o = ip.overlap(ip.parse('3.79.255.254-3.80.0.1'), ip.parse('3.80.0.0/12'));
  assert.deepEqual(ip.addresses(o, 10), ['3.80.0.0', '3.80.0.1']);
  assert.equal(ip.overlap(ip.parse('8.8.8.8'), ip.parse('3.80.0.0/12')), null);
  assert.equal(ip.addresses(ip.parse('10.0.0.0/23'), 256), null);
  assert.equal(ip.addresses(ip.parse('2600::/126'), 256).length, 4);
});
