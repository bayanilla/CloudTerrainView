# Methods

How CloudTerrainView reaches each result, and what it cannot tell you.

- [Inputs](#inputs)
- [Matching addresses to clouds](#matching-addresses-to-clouds)
- [Lookups](#lookups)
- [Exposure levels](#exposure-levels)
- [Known exploited vulnerabilities](#known-exploited-vulnerabilities)
- [Misconfigurations](#misconfigurations)
- [Government priority](#government-priority)
- [What it cannot establish](#what-it-cannot-establish)

## Inputs

The paste box is split on whitespace, commas, semicolons, pipes, quotes and brackets. Each piece is
read as an IPv4 or IPv6 address, CIDR or dash range after undoing common defanging (`[.]`, `(.)`,
`[dot]`, `[:]`). Host bits in a CIDR are ignored (`10.1.2.3/24` covers `10.1.2.0-10.1.2.255`).
Duplicates, including CIDRs that normalise to the same block, are dropped. Pieces that look like
addresses but aren't valid are listed as **not valid addresses**; anything else (headers, notes) as
**not addresses, skipped**.

## Matching addresses to clouds

Each provider's file is read into one shape: prefix, region, border group and services
(`src/providers.js`). Rows that list the same prefix once per service are merged, and the umbrella
tag every prefix carries (`AMAZON`, `AzureCloud`) is shown only when it is the only one.

- **AWS:** `prefixes` and `ipv6_prefixes`, every region.
- **Azure and Azure Government:** a prefix takes its region from the regional tags that list it
  (`AzureCloud.eastus`, `Storage.EastUS`) and its services from every tag that lists that exact
  prefix. Prefixes only in global tags get region `global`.
- **Google Cloud:** `scope` is the region.

Cloud prefixes are CIDR blocks, so any two are either nested or apart. A prefix overlaps an entry
`[s, e]` exactly when it starts inside `[s, e]`, or starts before `s` and contains `s`. The first set
is a run of the start-sorted prefix list, found by binary search; the second is at most one prefix
per prefix length, found by masking `s` to each length present (`src/ranges.js`). A test checks the
result against a plain scan of every bundled prefix.

**Inside cloud range** means the whole entry is inside the prefix; **Partly in cloud range** means
the entry also covers addresses outside it. An entry overlapping several prefixes (nested AWS
prefixes, or a large client block) gets one row per prefix.

Regions are grouped for the filter by name: `us-gov-*`, `usgov*` and `usdod*` are US Government;
other `us-*` and Azure's `eastus`, `westus2`, ... are US; and so on (`groupOf` in
`src/providers.js`).

## Lookups

Lookups are off by default. When on, the addresses to look up are planned from the match rows
(`src/rdns-plan.js`): by default only the part of each entry inside a cloud prefix; with **every
address I pasted**, entries outside the clouds too. Blocks of more than 256 addresses are not
expanded, an address is looked up once however many rows it appears in, and a check stops adding
blocks at 4,096 addresses. Every skipped row says why.

- **Shodan InternetDB** (no key): `https://internetdb.shodan.io/<ip>`, two at a time, 8 second
  timeout. Returns ports, hostnames, tags, CVEs and CPEs. Refreshed by Shodan about weekly.
- **Shodan API** (your key): `https://api.shodan.io/shodan/host/<ip>`, one a second, 10 second
  timeout. Adds organisation, last update and, per port, the page title, Server header, product and
  banner. A rejected key (HTTP 401 or 403) stops the run.
- **Reverse DNS:** a PTR query over DNS-over-HTTPS to Cloudflare or Google, eight at a time, 5 second
  timeout.

## Exposure levels

`src/exposure.js` gives each looked-up host a level from its Shodan answer:

| Level | Any of |
| --- | --- |
| Critical | A CVE in the KEV catalog; a Critical risky port; a Critical misconfiguration; tag `compromised`, `malware` or `c2` |
| High | Any CVE; a High risky port; a High misconfiguration; tag `eol-product` or `eol-os` |
| Medium | Any other open port |
| None seen | No open ports, or not in Shodan |

Risky ports (the full list is `RISKY_PORTS` in `src/exposure.js`):

- **Critical:** Telnet 23, MS RPC 135, NetBIOS 139, SMB 445, RDP 3389, VNC 5900/5901, WinRM
  5985/5986, SQL Server 1433, Oracle 1521, MySQL 3306, PostgreSQL 5432, Redis 6379, Elasticsearch
  9200, Memcached 11211, MongoDB 27017, CouchDB 5984, Cassandra 9042, Docker API 2375, etcd 2379,
  Kubelet 10250, rsync 873, NFS 2049, rpcbind 111, Modbus 502, Siemens S7 102, DNP3 20000, BACnet
  47808.
- **High:** FTP 21, TFTP 69, LDAP 389/636, PPTP 1723, SNMP 161, IPMI 623, Kubernetes API 6443,
  Docker TLS 2376, Kibana 5601, admin consoles 9000 and 10000, MQTT 1883.
- **Medium (named):** SSH 22, proxy 3128, 8080, 8443.

Hosts are ranked: KEV matches first, then by level, then government hosts, then by a score that
adds up CVEs, ports, risky services, tags and misconfigurations.

## Known exploited vulnerabilities

CISA's [Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
catalog lists CVEs attackers are known to use. The bundled copy (`data/kev.js`) comes from CISA's
own mirror, [cisagov/kev-data](https://github.com/cisagov/kev-data). Each Shodan CVE is looked up in
it by ID. A match makes the host Critical, puts it first, and names the vendor and product, and
whether CISA knows the CVE to be used by ransomware.

## Misconfigurations

`src/misconfig.js` reads what Shodan recorded about each port, with no new request to the host:

- **Page titles:** default IIS, Apache, nginx and Tomcat pages; `Index of /` directory listings;
  admin panels (phpMyAdmin, Jenkins, Kubernetes Dashboard, Portainer, Webmin, Kibana, Grafana,
  Tomcat Manager, router and firewall admin pages, printer and camera pages); VPN and remote
  access gateways.
- **Banners:** Elasticsearch, MongoDB, Redis, Memcached and the Docker API answering without a
  login; anonymous FTP.
- **Certificates:** expired TLS certificates.

Only the Shodan API returns titles and banners. With InternetDB the summary says the check needs a
key.

## Government priority

A host counts as government when its address is in a US Government region (AWS GovCloud, Azure
Government including DoD regions), or when its reverse DNS or Shodan hostnames end in one of the
government suffixes (`.gov`, `.mil` and any you add). Government hosts rank first within each level
and are counted in their own chip. The level itself is not raised, so a government host with only a
web server stays Medium.

## What it cannot establish

- **No answer is not "safe".** Shodan sees what its crawlers reached, about weekly for InternetDB.
  A port opened yesterday, or one that only answers some sources, may be missing.
- **CVEs are leads.** Shodan infers most CVEs from version banners; many are unverified.
- **Cloud ranges say who hosts an address, not who owns the workload.** A match in AWS means the
  address is AWS's, not that it belongs to your client.
- **Reverse DNS is what the owner published.** Many cloud hosts have no PTR at all.
- **Government hostnames depend on DNS and certificates** Shodan or the resolver returned. An
  agency host with no such name is not flagged.
