// What a looked-up address exposes, from its Shodan answer: which open
// ports are services that rarely belong on the internet, an exposure level
// for the host, and a ranked summary for the whole check. Shodan answers
// from data it already collected, so nothing here contacts a host.
//
// Levels, highest first:
//   Critical  a CVE in CISA's Known Exploited Vulnerabilities catalog (these
//             rank above everything else), remote access, file sharing, databases or cluster control
//             (RDP, SMB, Telnet, VNC, Redis, Docker API, ...), or Shodan
//             tags it compromised, malware or c2
//             (also misconfigurations rated Critical in misconfig.js, such
//             as an exposed phpMyAdmin or an Elasticsearch without a login)
//   High      known CVEs, other risky services (FTP, LDAP, PPTP, ...), an
//             end-of-life product, or a misconfiguration such as a default
//             IIS page or an open directory listing
//   Medium    other open ports, including SSH and web
//   None seen Shodan has no open ports, or no record
//
// Interface:
//   RISKY_PORTS, LEVELS
//   assess(shodanResult, kevCatalog?) -> { level, score, risky, tags, cves, kev }
//   fields(result, reason, kevCatalog?) -> { exposure, riskyServices, misconfigs, kevCves, kevRansomware }
//   hasFinding(row)       -> true when a looked-up row turned up anything (see below)
//   summarize(results, context?, kevCatalog?) -> { levels, services, misconfigs, hosts, kevHosts }
//
// Ranking: hosts with a known exploited CVE first, then by level; within a
// level, hosts that context() marks as priority (government hostnames,
// GovCloud and Azure Government) come first, then by score.
(function (root) {
  'use strict';

  const node = typeof module !== 'undefined' && module.exports;
  const kevLib = node ? require('./kev') : root.CTV.kev;
  const misconfigLib = node ? require('./misconfig') : root.CTV.misconfig;

  const LEVELS = { CRITICAL: 'Critical', HIGH: 'High', MEDIUM: 'Medium', NONE: 'None seen' };
  const ORDER = [LEVELS.CRITICAL, LEVELS.HIGH, LEVELS.MEDIUM, LEVELS.NONE];

  const C = LEVELS.CRITICAL;
  const H = LEVELS.HIGH;
  const M = LEVELS.MEDIUM;
  const RISKY_PORTS = {
    23: ['Telnet', C], 135: ['MS RPC', C], 139: ['NetBIOS', C], 445: ['SMB', C], 3389: ['RDP', C],
    5900: ['VNC', C], 5901: ['VNC', C], 5985: ['WinRM', C], 5986: ['WinRM', C],
    1433: ['SQL Server', C], 1521: ['Oracle DB', C], 3306: ['MySQL', C], 5432: ['PostgreSQL', C],
    6379: ['Redis', C], 9200: ['Elasticsearch', C], 11211: ['Memcached', C], 27017: ['MongoDB', C],
    5984: ['CouchDB', C], 9042: ['Cassandra', C], 2375: ['Docker API', C], 2379: ['etcd', C],
    10250: ['Kubelet', C], 873: ['rsync', C], 2049: ['NFS', C], 111: ['rpcbind', C],
    21: ['FTP', H], 69: ['TFTP', H], 389: ['LDAP', H], 636: ['LDAPS', H], 1723: ['PPTP', H],
    161: ['SNMP', H], 623: ['IPMI', H], 6443: ['Kubernetes API', H], 2376: ['Docker API (TLS)', H],
    5601: ['Kibana', H], 9000: ['Admin console', H], 10000: ['Webmin', H], 1883: ['MQTT', H],
    502: ['Modbus', C], 102: ['Siemens S7', C], 20000: ['DNP3', C], 47808: ['BACnet', C],
    22: ['SSH', M], 3128: ['Proxy', M], 8080: ['HTTP alt', M], 8443: ['HTTPS alt', M],
  };
  const BAD_TAGS = { compromised: C, malware: C, c2: C, 'eol-product': H, 'eol-os': H };
  const WEIGHT = { [C]: 10, [H]: 4, [M]: 1 };

  // Shodan result (see shodan.js) -> assessment, or null when there is no
  // usable answer (lookup failed, not looked up).
  function assess(result, catalog) {
    if (!result || !Array.isArray(result.ports) || result.status === 'Lookup failed') return null;
    const risky = [];
    for (const port of result.ports) {
      const known = RISKY_PORTS[port];
      if (known) risky.push({ port, name: known[0], level: known[1] });
    }
    const tags = (result.tags || []).map((t) => String(t).toLowerCase()).filter((t) => BAD_TAGS[t]);
    const cves = (result.vulns || []).length;
    const kev = kevLib.find(catalog, result.vulns);
    const misconfigs = misconfigLib.check(result.services);
    let score = cves * 2 + result.ports.length;
    for (const m of misconfigs) score += WEIGHT[m.level];
    for (const k of kev) score += k.ransomware ? 150 : 100;
    for (const r of risky) score += WEIGHT[r.level];
    for (const t of tags) score += WEIGHT[BAD_TAGS[t]];

    const levels = [...risky.map((r) => r.level), ...tags.map((t) => BAD_TAGS[t]), ...misconfigs.map((m) => m.level)];
    let level = LEVELS.NONE;
    if (kev.length || levels.includes(C)) level = C;
    else if (levels.includes(H) || cves) level = H;
    else if (result.ports.length) level = M;
    return { level, score, risky, tags, cves, kev, misconfigs };
  }

  function describe(a) {
    return [
      ...a.kev.map((k) => `Known exploited: ${k.cve}${k.name ? ` (${k.name})` : ''}${k.ransomware ? ', used by ransomware' : ''}`),
      ...a.misconfigs.map((m) => `${m.finding} (${m.port})`),
      ...a.risky.map((r) => `${r.name} (${r.port})`),
      ...a.tags.map((t) => `Shodan tag: ${t}`),
    ].join(', ');
  }

  function fields(result, reason, catalog) {
    const a = assess(result, catalog);
    if (!a) return { exposure: result ? '' : (reason || ''), riskyServices: '', misconfigs: '', kevCves: '', kevRansomware: '' };
    return {
      exposure: a.level,
      riskyServices: describe(a),
      misconfigs: a.misconfigs.map((m) => `${m.finding} (${m.port})`).join(', '),
      kevCves: a.kev.map((k) => k.cve).join(' '),
      kevRansomware: a.kev.some((k) => k.ransomware) ? 'Yes' : '',
    };
  }

  // results: Map ip -> Shodan result. context(ip) may add display fields
  // to each ranked host (its cloud and region, say).
  // Returns { levels: { level: n }, services: [{ name, port, level, hosts }],
  // hosts: [{ ip, level, score, risky, cves, kev, ... }] ranked worst first
  // (hosts with a known exploited CVE always first), kevHosts: n }.
  function summarize(results, context, catalog) {
    const levels = Object.fromEntries(ORDER.map((l) => [l, 0]));
    const services = new Map();
    const misconfigs = new Map();
    const hosts = [];
    let kevHosts = 0;
    for (const [ip, result] of results) {
      const a = assess(result, catalog);
      if (!a) continue;
      levels[a.level]++;
      if (a.kev.length) kevHosts++;
      for (const m of a.misconfigs) {
        if (!misconfigs.has(m.finding)) misconfigs.set(m.finding, { name: m.finding, level: m.level, hosts: new Set() });
        misconfigs.get(m.finding).hosts.add(ip);
      }
      for (const r of a.risky) {
        const key = r.name + '|' + r.port;
        if (!services.has(key)) services.set(key, { name: r.name, port: r.port, level: r.level, hosts: 0 });
        services.get(key).hosts++;
      }
      if (a.level !== LEVELS.NONE) {
        hosts.push({ ip, ...a, ports: result.ports, describe: describe(a), ...(context ? context(ip) : {}) });
      }
    }
    const rank = (l) => ORDER.indexOf(l);
    const flag = (b) => (b ? 1 : 0);
    hosts.sort((x, y) => flag(y.kev.length) - flag(x.kev.length) || rank(x.level) - rank(y.level)
      || flag(y.priority) - flag(x.priority) || y.score - x.score);
    const serviceList = [...services.values()]
      .sort((x, y) => rank(x.level) - rank(y.level) || y.hosts - x.hosts || x.port - y.port);
    const misconfigList = [...misconfigs.values()].map((m) => ({ ...m, hosts: m.hosts.size }))
      .sort((x, y) => rank(x.level) - rank(y.level) || y.hosts - x.hosts);
    return { levels, services: serviceList, misconfigs: misconfigList, hosts, kevHosts };
  }

  // A table row after lookups: true when Shodan or reverse DNS found
  // anything for its address (open ports, CVEs, tags, a hostname), or when
  // it is a row that was not expanded into addresses (a skipped block says
  // why it was skipped). An address with nothing found is noise when
  // someone pastes a /24 and uses two of its addresses.
  function hasFinding(row) {
    if (!row) return false;
    if (!row.ip) return true;
    return Boolean(row.ports || row.cves || row.kevCves || row.misconfigs || row.shodanTags
      || row.ptr || row.shodanHostnames);
  }

  const api = { RISKY_PORTS, LEVELS, ORDER, assess, fields, hasFinding, summarize };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else (root.CTV = root.CTV || {}).exposure = api;
})(this);
