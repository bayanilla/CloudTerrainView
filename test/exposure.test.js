const test = require('node:test');
const assert = require('node:assert/strict');
const exposure = require('../src/exposure');
const kev = require('../src/kev');
const gov = require('../src/gov');
const misconfig = require('../src/misconfig');

const { LEVELS } = exposure;
const host = (ports, extra = {}) => ({ status: ports.length ? 'Open ports' : 'No open ports', ports, hostnames: [], tags: [], vulns: [], org: '', lastSeen: '', ...extra });

const catalog = kev.parse({
  catalogVersion: '2026.12.18',
  dateReleased: '2026-12-18T19:46:51Z',
  vulnerabilities: [
    { cveID: 'CVE-2024-1111', vendorProject: 'Ivanti', product: 'Connect Secure', dateAdded: '2024-01-10', dueDate: '2024-01-31', knownRansomwareCampaignUse: 'Known' },
    { cveID: 'CVE-2023-2222', vendorProject: 'Citrix', product: 'NetScaler', dateAdded: '2023-07-19', dueDate: '2023-08-09', knownRansomwareCampaignUse: 'Unknown' },
  ],
});

test('risky services set the level', () => {
  assert.equal(exposure.assess(host([3389])).level, LEVELS.CRITICAL);
  assert.equal(exposure.assess(host([445, 80])).level, LEVELS.CRITICAL);
  assert.equal(exposure.assess(host([21])).level, LEVELS.HIGH);
  assert.equal(exposure.assess(host([22, 443])).level, LEVELS.MEDIUM);
  assert.equal(exposure.assess(host([443])).level, LEVELS.MEDIUM);
  assert.equal(exposure.assess(host([])).level, LEVELS.NONE);
});

test('CVEs and bad tags raise the level', () => {
  assert.equal(exposure.assess(host([443], { vulns: ['CVE-2021-1'] })).level, LEVELS.HIGH);
  assert.equal(exposure.assess(host([443], { tags: ['eol-product'] })).level, LEVELS.HIGH);
  assert.equal(exposure.assess(host([443], { tags: ['compromised'] })).level, LEVELS.CRITICAL);
});

test('failed and missing lookups have no assessment', () => {
  assert.equal(exposure.assess(null), null);
  assert.equal(exposure.assess({ status: 'Lookup failed', ports: [], tags: [], vulns: [] }), null);
  assert.deepEqual(exposure.fields(null, 'Not looked up: stopped'),
    { exposure: 'Not looked up: stopped', riskyServices: '', misconfigs: '', kevCves: '', kevRansomware: '' });
});

test('fields name the risky services for the table and CSV', () => {
  assert.deepEqual(exposure.fields(host([22, 3389, 443])), {
    exposure: LEVELS.CRITICAL, riskyServices: 'SSH (22), RDP (3389)', misconfigs: '', kevCves: '', kevRansomware: '',
  });
});

test('KEV: a known exploited CVE makes a host Critical and says so', () => {
  const h = host([443], { vulns: ['CVE-2024-1111', 'CVE-2020-9'] });
  assert.equal(exposure.assess(h).level, LEVELS.HIGH); // no catalog: just a CVE
  const f = exposure.fields(h, '', catalog);
  assert.equal(f.exposure, LEVELS.CRITICAL);
  assert.equal(f.kevCves, 'CVE-2024-1111');
  assert.equal(f.kevRansomware, 'Yes');
  assert.match(f.riskyServices, /^Known exploited: CVE-2024-1111 \(Ivanti Connect Secure\), used by ransomware/);
});

test('summary counts levels and services and ranks known exploited hosts first', () => {
  const results = new Map([
    ['192.0.2.1', host([3389, 445, 22], { vulns: ['CVE-2019-1', 'CVE-2019-2'] })],
    ['192.0.2.2', host([443], { vulns: ['CVE-2023-2222'] })],
    ['192.0.2.3', host([22])],
    ['192.0.2.4', host([])],
    ['192.0.2.5', { status: 'Lookup failed', ports: [], tags: [], vulns: [], detail: 'Timed out' }],
    ['192.0.2.6', host([3389])],
  ]);
  const s = exposure.summarize(results, (ip) => ({ where: ip.endsWith('1') ? 'AWS us-east-1' : '' }), catalog);
  assert.deepEqual(s.levels, { Critical: 3, High: 0, Medium: 1, 'None seen': 1 });
  assert.equal(s.kevHosts, 1);
  assert.deepEqual(s.hosts.map((h) => h.ip), ['192.0.2.2', '192.0.2.1', '192.0.2.6', '192.0.2.3']);
  assert.equal(s.hosts[1].where, 'AWS us-east-1');
  assert.deepEqual(s.services.map((x) => [x.name, x.hosts]), [['RDP', 2], ['SMB', 1], ['SSH', 2]]);
});

test('KEV: parse, compact and expand keep every CVE', () => {
  assert.equal(catalog.version, '2026.12.18');
  assert.equal(catalog.released, '2026-12-18');
  assert.deepEqual(kev.expand(kev.compact(catalog)), catalog);
  assert.deepEqual(kev.find(catalog, ['cve-2023-2222', 'CVE-1999-0001']).map((k) => k.cve), ['CVE-2023-2222']);
  assert.deepEqual(kev.find(null, ['CVE-2023-2222']), []);
  assert.throws(() => kev.parse({ prefixes: [] }), /KEV/);
});

test('the bundled KEV catalog loads', () => {
  const vm = require('node:vm');
  const sandbox = {};
  vm.runInNewContext(require('node:fs').readFileSync(require('node:path').join(__dirname, '..', 'data', 'kev.js'), 'utf8'), sandbox);
  const c = kev.expand(sandbox.CTV.bundledKev);
  assert.ok(c.byCve.size > 1000);
  assert.match(c.released, /^\d{4}-\d{2}-\d{2}$/);
});

test('gov: suffixes are read forgivingly', () => {
  assert.deepEqual(gov.suffixes(gov.DEFAULT_SUFFIXES), ['.gov', '.mil']);
  assert.deepEqual(gov.suffixes(' gov; *.mil, .fed.us  state.tx.us. gov'), ['.gov', '.mil', '.fed.us', '.state.tx.us']);
  assert.deepEqual(gov.suffixes(''), []);
});

test('gov: hostnames from reverse DNS and Shodan under the suffixes', () => {
  const list = gov.suffixes('.gov, .mil');
  assert.deepEqual(gov.names({ ptr: 'mail.agency.gov', shodanHostnames: 'www.army.mil portal.example.com' }, list),
    ['mail.agency.gov', 'www.army.mil']);
  assert.deepEqual(gov.names({ ptr: 'gov', shodanHostnames: '' }, list), ['gov']);
  assert.deepEqual(gov.names({ ptr: 'notgov.com mygov.example', shodanHostnames: 'x.government.com' }, list), []);
  assert.deepEqual(gov.names({ ptr: 'MAIL.AGENCY.GOV.' }, list), ['mail.agency.gov']);
  assert.deepEqual(gov.names({ ptr: 'mail.agency.gov' }, []), []);
});

const svc = (port, extra) => ({ port, title: '', server: '', product: '', banner: '', certExpired: false, ...extra });

test('misconfig: default pages, listings and admin panels from page titles', () => {
  const found = misconfig.check([
    svc(80, { title: 'IIS Windows Server' }),
    svc(8080, { title: 'Index of /backup' }),
    svc(8443, { title: 'phpMyAdmin' }),
    svc(81, { title: 'Welcome to nginx!' }),
    svc(82, { title: 'Apache2 Ubuntu Default Page: It works' }),
    svc(443, { title: 'Agency portal', certExpired: true }),
    svc(444, { title: 'GlobalProtect Portal' }),
  ]);
  assert.deepEqual(found.map((f) => [f.finding, f.port, f.level]), [
    ['Default IIS page', 80, 'High'],
    ['Open directory listing', 8080, 'High'],
    ['phpMyAdmin exposed', 8443, 'Critical'],
    ['Default nginx page', 81, 'High'],
    ['Default Apache page', 82, 'High'],
    ['Expired TLS certificate', 443, 'Medium'],
    ['VPN or remote access gateway', 444, 'Medium'],
  ]);
});

test('misconfig: data stores answering without a login, from banners', () => {
  const found = misconfig.check([
    svc(9200, { banner: 'HTTP/1.1 200 OK ... "tagline" : "You Know, for Search"' }),
    svc(6379, { banner: '# Server\r\nredis_version:7.2.4' }),
    svc(2375, { banner: '{"ApiVersion":"1.43"}' }),
    svc(8080, { banner: '{"ApiVersion":"1.43"}' }), // only on Docker's ports
    svc(21, { banner: '220 FTP ready\r\n230 Login successful (anonymous)' }),
  ]);
  assert.deepEqual(found.map((f) => f.finding), [
    'Elasticsearch without authentication', 'Redis without authentication', 'Docker API without authentication', 'Anonymous FTP',
  ]);
  assert.deepEqual(misconfig.check([svc(80, { title: 'Agency home' })]), []);
  assert.deepEqual(misconfig.check(undefined), []);
});

test('misconfig findings raise the level and show in fields and the summary', () => {
  const h = host([80], { services: [svc(80, { title: 'IIS Windows Server' })] });
  const f = exposure.fields(h);
  assert.equal(f.exposure, LEVELS.HIGH);
  assert.equal(f.misconfigs, 'Default IIS page (80)');
  assert.equal(f.riskyServices, 'Default IIS page (80)');
  const s = exposure.summarize(new Map([['192.0.2.9', h]]));
  assert.deepEqual(s.misconfigs, [{ name: 'Default IIS page', level: 'High', hosts: 1 }]);
});

test('government hosts rank first within their level', () => {
  const results = new Map([
    ['192.0.2.1', host([443, 8443, 8080])],
    ['192.0.2.2', host([443])],
    ['192.0.2.3', host([3389])],
  ]);
  const s = exposure.summarize(results, (ip) => ({ priority: ip === '192.0.2.2' }));
  assert.deepEqual(s.hosts.map((h) => h.ip), ['192.0.2.3', '192.0.2.2', '192.0.2.1']);
});

test('hasFinding keeps addresses with anything found and drops empty ones', () => {
  assert.equal(exposure.hasFinding({ ip: '192.0.2.1', ports: '443' }), true);
  assert.equal(exposure.hasFinding({ ip: '192.0.2.2', ptr: 'mail.agency.gov' }), true);
  assert.equal(exposure.hasFinding({ ip: '192.0.2.3', shodanTags: 'cloud' }), true);
  assert.equal(exposure.hasFinding({ ip: '192.0.2.4', ports: '', ptr: '', shodan: 'Not in Shodan', hostType: 'No PTR' }), false);
  assert.equal(exposure.hasFinding({ ip: '', hostType: 'Not looked up: more than 256 addresses' }), true);
  assert.equal(exposure.hasFinding(null), false);
});
