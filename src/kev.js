// CISA's Known Exploited Vulnerabilities catalog (KEV): CVEs attackers are
// known to be using. A host whose Shodan CVEs include one of these goes to
// the top of the exposure list. The catalog ships with the page
// (data/kev.js, refreshed by scripts/update-ranges.js) and a newer saved
// copy can be loaded from a file; the page never downloads it.
//
// Interface:
//   parse(json)       -> catalog from CISA's known_exploited_vulnerabilities.json
//   compact(catalog) / expand(compactCatalog)
//   find(catalog, cves) -> [{ cve, name, dateAdded, dueDate, ransomware }] for the CVEs in KEV
(function (root) {
  'use strict';

  // -> { version, released, byCve: Map cve -> { name, dateAdded, dueDate, ransomware } }
  function parse(json) {
    if (!json || !Array.isArray(json.vulnerabilities) || !json.vulnerabilities.some((v) => v && v.cveID)) {
      throw new Error('This does not look like the CISA KEV catalog (no "vulnerabilities" list).');
    }
    const byCve = new Map();
    for (const v of json.vulnerabilities) {
      if (!v || typeof v.cveID !== 'string') continue;
      byCve.set(v.cveID.toUpperCase(), {
        name: [v.vendorProject, v.product].filter(Boolean).join(' '),
        dateAdded: v.dateAdded || '',
        dueDate: v.dueDate || '',
        ransomware: /^known$/i.test(v.knownRansomwareCampaignUse || ''),
      });
    }
    return { version: String(json.catalogVersion || ''), released: String(json.dateReleased || '').slice(0, 10), byCve };
  }

  // { version, released, vulns: [[cve, name, dateAdded, dueDate, ransomware 0/1]] }
  function compact(catalog) {
    return {
      version: catalog.version,
      released: catalog.released,
      vulns: [...catalog.byCve].map(([cve, v]) => [cve, v.name, v.dateAdded, v.dueDate, v.ransomware ? 1 : 0]),
    };
  }

  function expand(c) {
    return {
      version: c.version,
      released: c.released,
      byCve: new Map(c.vulns.map(([cve, name, dateAdded, dueDate, r]) => [cve, { name, dateAdded, dueDate, ransomware: r === 1 }])),
    };
  }

  function find(catalog, cves) {
    if (!catalog) return [];
    const out = [];
    for (const cve of cves || []) {
      const hit = catalog.byCve.get(String(cve).toUpperCase());
      if (hit) out.push({ cve: String(cve).toUpperCase(), ...hit });
    }
    return out;
  }

  const api = { parse, compact, expand, find };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else (root.CTV = root.CTV || {}).kev = api;
})(this);
