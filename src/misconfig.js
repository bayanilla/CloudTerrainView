// Misconfigurations spotted passively, from what Shodan already recorded
// about each open port: the web page title, the Server header, the product
// and the start of the banner. Nothing here contacts a host: these are the
// pages and banners Shodan's own crawlers saw. Only the Shodan API (with a
// key) returns them; InternetDB answers carry no titles or banners, so
// without a key there is nothing to check.
//
// Interface:
//   RULES
//   check(services) -> [{ finding, port, level }] for a Shodan result's services list
(function (root) {
  'use strict';

  const C = 'Critical';
  const H = 'High';
  const M = 'Medium';

  // { finding, level, title?, banner?, server?, ports? } where title, banner
  // and server are patterns and ports, when set, limits the rule to them.
  const RULES = [
    // Default and test pages: the server was stood up and left as installed.
    { finding: 'Default IIS page', level: H, title: /^IIS\d*( Windows( Server)?)?$|Internet Information Services/i },
    { finding: 'Default Apache page', level: H, title: /Apache2? \w* ?Default Page|Test Page for the Apache|^It works!?$/i },
    { finding: 'Default nginx page', level: H, title: /^Welcome to nginx/i },
    { finding: 'Default Tomcat page', level: H, title: /^Apache Tomcat(\/[\d.]+)?$/i },
    { finding: 'Default web server page', level: H, title: /^(Welcome to CentOS|Test Page for the Nginx|Welcome to OpenResty|Default Web Site Page|Site not configured|Web Server's Default Page)/i },
    // Directory listings.
    { finding: 'Open directory listing', level: H, title: /^Index of \//i },
    { finding: 'Open directory listing', level: H, title: /^Directory listing for \//i },
    // Admin and management panels that should not face the internet.
    { finding: 'phpMyAdmin exposed', level: C, title: /phpMyAdmin/i },
    { finding: 'Jenkins exposed', level: H, title: /\[Jenkins\]|^Jenkins$/i },
    { finding: 'Kubernetes dashboard exposed', level: C, title: /Kubernetes Dashboard/i },
    { finding: 'Portainer exposed', level: H, title: /^Portainer/i },
    { finding: 'Webmin exposed', level: H, title: /Webmin|Usermin/i },
    { finding: 'Grafana exposed', level: M, title: /^Grafana$/i },
    { finding: 'Kibana exposed', level: H, title: /^Kibana$|Elastic(search)? Kibana/i },
    { finding: 'Tomcat manager exposed', level: H, title: /Tomcat (Web Application )?Manager/i },
    { finding: 'Router or firewall admin page', level: H, title: /RouterOS|pfSense|OPNsense|DD-WRT|SonicWall - Authentication|Web Configurator/i },
    { finding: 'Printer or IoT admin page', level: M, title: /HP LaserJet|Printer Status|EWS|IP Camera|Hikvision|NETSURVEILLANCE/i },
    // Edge devices: expected to face the internet, but the most exploited
    // products in CISA's catalog, so worth knowing about.
    { finding: 'VPN or remote access gateway', level: M, title: /GlobalProtect|FortiGate|Fortinet|Pulse Connect|Ivanti Connect|Citrix Gateway|NetScaler|Cisco ASA|AnyConnect|SonicWall/i },
    // Data stores answering without a login.
    { finding: 'Elasticsearch without authentication', level: C, banner: /You Know, for Search/ },
    { finding: 'MongoDB without authentication', level: C, banner: /MongoDB Server Information[\s\S]*databases/i },
    { finding: 'Redis without authentication', level: C, banner: /redis_version:/ },
    { finding: 'Docker API without authentication', level: C, banner: /"ApiVersion"|ApiVersion:/, ports: [2375, 2376, 4243] },
    { finding: 'Anonymous FTP', level: H, banner: /230[- ].*(anonymous|guest)|Anonymous access (granted|allowed)/i },
    { finding: 'Memcached without authentication', level: C, banner: /STAT pid \d+/ },
  ];

  function check(services) {
    const out = [];
    const seen = new Set();
    for (const s of Array.isArray(services) ? services : []) {
      for (const rule of RULES) {
        if (rule.ports && !rule.ports.includes(s.port)) continue;
        const hit = (rule.title && rule.title.test(s.title || ''))
          || (rule.banner && rule.banner.test(s.banner || ''))
          || (rule.server && rule.server.test(s.server || ''));
        if (!hit) continue;
        const key = rule.finding + '|' + s.port;
        if (seen.has(key)) continue;
        seen.add(key);
        out.push({ finding: rule.finding, port: s.port, level: rule.level });
      }
      if (s.certExpired && !seen.has('cert|' + s.port)) {
        seen.add('cert|' + s.port);
        out.push({ finding: 'Expired TLS certificate', port: s.port, level: M });
      }
    }
    return out;
  }

  const api = { RULES, check };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else (root.CTV = root.CTV || {}).misconfig = api;
})(this);
