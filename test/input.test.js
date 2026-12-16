const test = require('node:test');
const assert = require('node:assert/strict');
const { parse } = require('../src/input');

const inputs = (text) => parse(text).entries.map((e) => e.input);

test('accepts newlines, commas, semicolons, tabs and spaces in any mix', () => {
  const text = '3.80.0.1\n3.80.0.2, 3.80.0.3;3.80.0.4\t3.80.0.5   3.80.0.6\r\n3.80.0.7|3.80.0.8';
  assert.equal(parse(text).entries.length, 8);
});

test('accepts CIDRs, single IPs and dash ranges, with or without spaces', () => {
  assert.deepEqual(inputs('3.80.0.0/16 52.1.1.1 10.0.0.1-10.0.0.9 10.1.0.1 - 10.1.0.9 10.2.0.1 \u2013 10.2.0.9'),
    ['3.80.0.0/16', '52.1.1.1', '10.0.0.1-10.0.0.9', '10.1.0.1-10.1.0.9', '10.2.0.1-10.2.0.9']);
});

test('undefangs and strips surrounding junk', () => {
  assert.deepEqual(inputs('3[.]80[.]0[.]1 "52.1.1.1" [44.2.2.2] ip:18.3.3.3 54.4.4.4:443'),
    ['3.80.0.1', '52.1.1.1', '44.2.2.2', '18.3.3.3', '54.4.4.4']);
});

test('pasted CSV column with header: header is ignored, not an error', () => {
  const r = parse('ip_address,owner\n3.80.0.1,web team\n3.80.0.2,db team');
  assert.deepEqual(r.entries.map((e) => e.input), ['3.80.0.1', '3.80.0.2']);
  assert.ok(r.ignored.includes('ip_address'));
  assert.equal(r.invalid.length, 0);
});

test('reports invalid addresses', () => {
  const r = parse('10.0.0.300 10.0.0.0/40 1.2.3 1::2::3 1:2:3:4:5:6:7:8:9 12345::1 2600::/129 3.80.0.1');
  assert.deepEqual(r.entries.map((e) => e.input), ['3.80.0.1']);
  assert.deepEqual(r.invalid, ['10.0.0.300', '10.0.0.0/40', '1.2.3', '1::2::3', '1:2:3:4:5:6:7:8:9', '12345::1', '2600::/129']);
});

test('reads IPv6: compressed, full, CIDR, bracketed, zoned, uppercase, IPv4 tail', () => {
  const r = parse('2600:1f18::/36 fe80::1%eth0 [2600:1f18::5]:443 2600:1F18:0:0:0:0:0:9 :: ::ffff:3.80.0.1');
  assert.deepEqual(r.entries.map((e) => e.input),
    ['2600:1f18::/36', 'fe80::1', '2600:1f18::5', '2600:1F18:0:0:0:0:0:9', '::', '::ffff:3.80.0.1']);
  assert.ok(r.entries.every((e) => e.family === 6));
  assert.equal(r.invalid.length, 0);
});

test('reads defanged IPv6 and IPv6 dash ranges', () => {
  assert.deepEqual(inputs('2600[:]1f18[::]1 2600:1f18[::]/36 2600::a - 2600::f 2600::1 \u2013 2600::9'),
    ['2600:1f18::1', '2600:1f18::/36', '2600::a-2600::f', '2600::1-2600::9']);
});

test('times and MACs are not mistaken for IPv6', () => {
  const r = parse('12:30:45 00:1a:2b:3c:4d:5e');
  assert.equal(r.entries.length, 0);
  assert.equal(r.invalid.length, 0);
});

test('mixed IPv4 and IPv6 paste', () => {
  const r = parse('ip\n3.80.0.1\n2600:1f18::1\n10.0.0.0/24, 2600:1f18::/32');
  assert.deepEqual(r.entries.map((e) => [e.input, e.family]),
    [['3.80.0.1', 4], ['2600:1f18::1', 6], ['10.0.0.0/24', 4], ['2600:1f18::/32', 6]]);
});

test('drops duplicates, including CIDRs that normalise to the same block', () => {
  assert.deepEqual(inputs('3.80.0.1 3.80.0.1 10.0.0.0/24 10.0.0.7/24'), ['3.80.0.1', '10.0.0.0/24']);
  assert.deepEqual(inputs('2600::1 2600:0:0:0:0:0:0:1 2600::/16 2600::5/16'), ['2600::1', '2600::/16']);
});

test('empty and nullish input', () => {
  assert.equal(parse('').entries.length, 0);
  assert.equal(parse(null).entries.length, 0);
});

test('bulleted lists stay separate addresses, not one range', () => {
  assert.deepEqual(inputs('- 3.80.12.4\n- 52.94.0.1'), ['3.80.12.4', '52.94.0.1']);
  assert.deepEqual(inputs('3.80.12.4\n-\n52.94.0.1'), ['3.80.12.4', '52.94.0.1']);
  assert.deepEqual(inputs('- 2600:1f18:abcd::1\n- 2600:1f18:abcd::9'), ['2600:1f18:abcd::1', '2600:1f18:abcd::9']);
  assert.deepEqual(inputs('* 52.94.0.1\n* 3.80.12.4'), ['52.94.0.1', '3.80.12.4']);
});

test('short last-octet ranges expand to a full range', () => {
  const r = parse('10.0.0.1-50 10.0.1.1 - 9');
  assert.deepEqual(r.entries.map((e) => e.input), ['10.0.0.1-10.0.0.50', '10.0.1.1-10.0.1.9']);
  assert.deepEqual(parse('10.0.0.50-1').invalid, ['10.0.0.50-1']);
});

test('tokens with leftovers are reported, never silently cut', () => {
  const r = parse('10.0.0.0/8888 10.0.0.1-10.0 3.80.0.1');
  assert.deepEqual(r.entries.map((e) => e.input), ['3.80.0.1']);
  assert.deepEqual(r.invalid, ['10.0.0.0/8888', '10.0.0.1-10.0']);
});
