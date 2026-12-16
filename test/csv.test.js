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
