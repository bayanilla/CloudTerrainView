# Changelog

Notable changes for analysts.

## Unreleased

- **Less noise.** After a lookup, the results show only addresses where something was found, and say how many empty ones were hidden. A toggle shows them all again.
- **Exposure visibility.** With Shodan on, each host gets an exposure level (Critical, High,
  Medium, None seen) from its open services, CVEs, Shodan tags and misconfigurations. A new Exposure
  summary counts hosts by level, lists misconfigurations and risky services (RDP, SMB, Telnet,
  databases, Docker, Kubelet, ...) with how many hosts have each, and ranks the most exposed hosts.
- **CISA Known Exploited Vulnerabilities.** Shodan CVEs are checked against a bundled copy of the KEV
  catalog. Matches make the host Critical, rank it first, name the product and say when ransomware
  uses the CVE.
- **Misconfigurations** from the page titles and banners Shodan recorded (with an API key): default
  IIS, Apache, nginx and Tomcat pages, open directory listings, exposed admin panels, databases and
  the Docker API answering without a login, anonymous FTP, expired certificates.
- **Government priority.** Hosts in AWS GovCloud or Azure Government, or with `.gov`/`.mil` hostnames
  (suffixes are configurable), rank first within each level, are counted, and can be filtered to.
- **Every cloud and region.** AWS in every region, Azure, Azure Government and Google Cloud, IPv4
  and IPv6, with filters by cloud and by region group (US, US Government, Europe, ...).
- **No download step.** The range lists and the KEV catalog ship with the page and refresh weekly
  through a GitHub Action. Newer saved copies can still be loaded from a file.
- **Look up every address**, not only those in cloud ranges, to cover on-premises hosts.
- **Faster on large lists.** Matching uses an index (a 50,000-address paste matches in well under a
  second), the table draws 500 rows at a time, and the lookup limit rose from 1,024 to 4,096.
- **The results table fits the page.** Related fields share a cell, so it no longer scrolls
  sideways. The CSV keeps one column per field.
- Reverse DNS also recognises Google Cloud's default VM names and Azure and Google provider names.
