const test = require('node:test');
const assert = require('node:assert/strict');
const ipv4 = require('../src/ipv4');

test('toInt and toIp round-trip', () => {
  assert.equal(ipv4.toInt('0.0.0.0'), 0);
  assert.equal(ipv4.toInt('255.255.255.255'), 4294967295);
  assert.equal(ipv4.toIp(ipv4.toInt('3.80.1.200')), '3.80.1.200');
  assert.equal(ipv4.toInt('10.0.0.256'), null);
  assert.equal(ipv4.toInt('10.0.0'), null);
});

test('parseCidr normalises host bits and handles bare IPs', () => {
  const r = ipv4.parseCidr('10.1.2.3/24');
  assert.equal(ipv4.toIp(r.start), '10.1.2.0');
  assert.equal(ipv4.toIp(r.end), '10.1.2.255');
  assert.deepEqual(ipv4.parseCidr('10.1.2.3'), { start: ipv4.toInt('10.1.2.3'), end: ipv4.toInt('10.1.2.3') });
  assert.equal(ipv4.size(ipv4.parseCidr('0.0.0.0/0')), 2 ** 32);
});

test('parseCidr rejects bad prefixes', () => {
  assert.equal(ipv4.parseCidr('10.0.0.0/33'), null);
  assert.equal(ipv4.parseCidr('10.0.0.0/'), null);
  assert.equal(ipv4.parseCidr('10.0.0.0/8/8'), null);
  assert.equal(ipv4.parseCidr('10.0.0.0/abc'), null);
});

test('parseDashRange', () => {
  const r = ipv4.parseDashRange('10.0.0.1-10.0.0.20');
  assert.equal(ipv4.size(r), 20);
  assert.equal(ipv4.parseDashRange('10.0.0.20-10.0.0.1'), null);
});

test('relation', () => {
  const aws = ipv4.parseCidr('3.80.0.0/12');
  assert.equal(ipv4.relation(ipv4.parseCidr('3.80.1.5'), aws), 'inside');
  assert.equal(ipv4.relation(ipv4.parseCidr('3.0.0.0/8'), aws), 'partial');
  assert.equal(ipv4.relation(ipv4.parseCidr('8.8.8.8'), aws), null);
});
