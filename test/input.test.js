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

test('reports invalid addresses and IPv6 separately', () => {
  const r = parse('10.0.0.300 10.0.0.0/40 1.2.3 2600:1f18::/36 fe80::1 3.80.0.1');
  assert.deepEqual(r.entries.map((e) => e.input), ['3.80.0.1']);
  assert.deepEqual(r.invalid, ['10.0.0.300', '10.0.0.0/40', '1.2.3']);
  assert.deepEqual(r.unsupported, ['2600:1f18::/36', 'fe80::1']);
});

test('drops duplicates, including CIDRs that normalise to the same block', () => {
  assert.deepEqual(inputs('3.80.0.1 3.80.0.1 10.0.0.0/24 10.0.0.7/24'), ['3.80.0.1', '10.0.0.0/24']);
});

test('empty and nullish input', () => {
  assert.equal(parse('').entries.length, 0);
  assert.equal(parse(null).entries.length, 0);
});
