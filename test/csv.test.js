const test = require('node:test');
const assert = require('node:assert/strict');
const { toCsv } = require('../src/csv');

const columns = [{ key: 'a', label: 'A' }, { key: 'b', label: 'B' }];

test('writes a header and rows with CRLF', () => {
  assert.equal(toCsv([{ a: 1, b: 'x' }], columns), 'A,B\r\n1,x\r\n');
});

test('quotes commas, quotes and newlines', () => {
  assert.equal(toCsv([{ a: 'EC2, S3', b: 'say "hi"' }], columns), 'A,B\r\n"EC2, S3","say ""hi"""\r\n');
});

test('neutralises spreadsheet formulas', () => {
  assert.equal(toCsv([{ a: '=HYPERLINK("x")', b: '@SUM(1)' }], columns), 'A,B\r\n"\'=HYPERLINK(""x"")",\'@SUM(1)\r\n');
});

test('empty values become empty cells', () => {
  assert.equal(toCsv([{ a: null }], columns), 'A,B\r\n,\r\n');
});

test('big IPv6 address counts export as readable text', () => {
  const aws = require('../src/aws');
  const { parse } = require('../src/input');
  const rows = aws.match(parse('2600::/64 2600::1-2600::ffff:ffff:ffff:ffff:ffff').entries, aws.load({ prefixes: [] }), []);
  const cols = [{ key: 'input', label: 'Entry' }, { key: 'addresses', label: 'Addresses' }];
  assert.equal(toCsv(rows, cols), 'Entry,Addresses\r\n2600::/64,2^64\r\n2600::1-2600::ffff:ffff:ffff:ffff:ffff,1208925819614629174706175\r\n');
});
