# CloudTerrainView

**Exposure visibility for a client's IP space: where it sits in the cloud, and what is open on it.**

![CloudTerrainView exposure summary: a host with known exploited CVEs and RDP ranked first, a GovCloud host with FTP next, then the rest by level (fabricated sample data)](screenshots/exposure.png)

CloudTerrainView takes the addresses you paste and shows which of them sit in AWS, Azure, Azure
Government or Google Cloud, by region and service. Turn on Shodan and it adds what is already known
to be open on each one: risky services, known CVEs, CVEs in CISA's Known Exploited Vulnerabilities
catalog and misconfigurations like default IIS pages, all ranked into one exposure list. It never
scans, probes or contacts the hosts you paste.

> **Passive by construction.** The page is a single local HTML file. Its Content-Security-Policy
> lets it talk to Shodan and two DNS-over-HTTPS resolvers only, and only once you turn those
> lookups on. See [Privacy](#privacy).

## Quickstart

1. Download or clone this repository.
2. Open `index.html` in a browser (double-click works, no install, no server).
3. Paste your IPs, tick **Look up open ports, risky services and known CVEs on Shodan**, and press
   **Check** (or Ctrl/Cmd+Enter).
4. Read the **Exposure** summary, then **Export CSV** for the full table.

The cloud range lists and the CISA KEV catalog ship with the page in `data/`, so nothing needs
downloading first. A GitHub Action refreshes them every week; see [Updating](#updating).

## How it works

1. **Read:** the paste box takes whatever you have and lists anything it can't use, so nothing
   disappears silently.
2. **Match:** each entry is matched against every bundled cloud prefix, IPv4 and IPv6, in
   your browser. A 50,000-address paste reads and matches in well under a second.
3. **Look up (opt-in):** Shodan answers from data it has already collected, and reverse DNS asks a
   public resolver for each address's PTR record. Your hosts are never contacted.
4. **Rank:** every host gets an exposure level from its open services, CVEs, KEV matches,
   Shodan tags and misconfigurations. Government hosts rank first within each level.
5. **Export:** one CSV row per looked-up address, with every field in its own column.

[Methods](docs/METHODS.md) explains each step and its limits.

## What it reads

| Input | Formats | What it adds |
| --- | --- | --- |
| Your IP space | One per line, comma or semicolon separated, a spreadsheet column (headers skipped), single IPs, CIDRs (`10.0.0.0/24`, `2600:1f18::/36`), ranges (`10.0.0.1-10.0.0.50`, `10.0.0.1-50`), defanged (`10[.]0[.]0[.]1`), bracketed or zoned IPv6, IPv4-mapped IPv6 | The entries to check |
| AWS | `ip-ranges.json`, every region including GovCloud, China and local zones | Region, border group and service (EC2, S3, CloudFront, ...) |
| Azure | Service tags `ServiceTags_Public_*.json` | Region and service tag |
| Azure Government | Service tags `ServiceTags_AzureGovernment_*.json` | Government regions (US Gov Virginia, DoD East, ...) |
| Google Cloud | `cloud.json` | Region (scope) |
| CISA KEV | `known_exploited_vulnerabilities.json` | Which Shodan CVEs attackers are known to use, and which ransomware uses |
| Shodan (opt-in) | InternetDB without a key, the Shodan API with your key | Open ports, CVEs, tags, hostnames; with a key also the organisation, last seen date, page titles and banners |
| Reverse DNS (opt-in) | DNS-over-HTTPS via Cloudflare or Google Public DNS | PTR hostnames: default cloud VM names and government hostnames |

All four reference lists are bundled. To use a newer copy, save it from the provider and load it with
**Load saved lists**; the page works out which provider's file it is.

## Check your IP space

- **Clouds to check** and **Regions to check** narrow the match. Regions are grouped as US, US
  Government (AWS GovCloud, Azure Government and DoD), Canada & Latin America, Europe, Asia
  Pacific, Middle East & Africa, and Global.
- **What to look up** chooses the addresses sent to Shodan and reverse DNS: **in cloud ranges
  only** (the default) or **every address I pasted**, which covers on-premises and other hosting too.
- **Government hostnames end in** sets the suffixes that count as government (`.gov, .mil` by
  default; add `fed.us` or a state's domain). The page remembers your list.
- **Shodan API key** (optional) switches from InternetDB to the Shodan API, which is needed for
  misconfiguration checks. The key only goes to `api.shodan.io`, never into the table or export,
  and is forgotten when you close the page unless you tick **Remember in this browser**.

## Read the results

The **Exposure** summary counts hosts by level, lists misconfigurations and risky services with
how many hosts have each, and ranks the most exposed hosts. **Show all** lists every host with
something open.

| Level | Meaning |
| --- | --- |
| Critical | A CVE in CISA's KEV catalog (always ranked first), or remote access, file sharing, databases or cluster control open to the internet (RDP, SMB, Telnet, VNC, WinRM, Redis, MongoDB, Docker API, Kubelet, ...), an exposed admin panel such as phpMyAdmin, a data store answering without a login, or a Shodan tag of `compromised`, `malware` or `c2` |
| High | Known CVEs, other risky services (FTP, LDAP, SNMP, IPMI, PPTP, Kubernetes API, ...), an end-of-life product, or a misconfiguration such as a default IIS, Apache or nginx page or an open directory listing |
| Medium | Other open ports, including SSH, web and VPN gateways |
| None seen | Shodan has no open ports for the address, or no record of it |

Within a level, **government hosts come first**: addresses in AWS GovCloud or Azure Government,
and addresses with a government hostname. The chips count them, and their rows carry an accent bar.

The results table packs related fields into each cell, so it fits the page without scrolling
sideways:

| Column | Shows |
| --- | --- |
| Address | The looked-up IP, and the entry it came from |
| Cloud | AWS, Azure, Azure Government or Google Cloud, the matched prefix, and "Partly in this range" when the entry spills outside it |
| Region and services | Region code and name, border group (AWS local zones), cloud services |
| Hostnames | PTR hostname and its type, Shodan hostnames, government hostnames |
| Exposure | Level, findings (KEV CVEs, misconfigurations, risky services), ports, CVEs, tags; with a key also organisation and last seen |

| Hostname type | Meaning |
| --- | --- |
| Generic EC2 hostname | AWS's default `ec2-…compute…amazonaws.com` name: often a resource stood up without a proper domain |
| Generic Google Cloud hostname | Google's default `…bc.googleusercontent.com` name |
| Cloud provider hostname | Another provider-owned name (CloudFront, S3, `cloudapp.azure.com`, App Service, ...) |
| Custom hostname | A name someone set, usually the client's own domain |
| No PTR / Lookup failed / Not looked up | No record, a resolver or network error, or skipped (the reason is given) |

Once a lookup has run, the table shows **only addresses with something found** (open ports, CVEs,
Shodan tags or a hostname), so a /24 where you use two addresses shows two rows, not 256. A line above
the table says how many empty addresses were hidden; untick the toggle to see them all. Other
toggles narrow the table and the export together: hide addresses with no cloud match, only known
exploited CVEs, only Critical and High, only addresses Shodan has a record of, only government
hostnames. Large results draw 500 rows at a time; **Show more** and **Show all** draw the rest, and
the export always has every row.

## What the export holds

`cloudterrainview-<date>-<time>.csv`, UTF-8 with a byte-order mark so Excel opens it cleanly, and
formula-safe. One row per looked-up address (one per entry before lookups run), with these columns
as they apply: entry, address count, match, cloud, cloud prefix, region, region code, border group,
cloud services, IP, PTR hostname, hostname type, exposure, findings, misconfigurations, known
exploited CVEs (CISA KEV), KEV used by ransomware, Shodan status, open ports, known CVEs, Shodan
tags, Shodan hostnames, Shodan org and last seen (with a key), government hostnames, and the
publication date of the range list each row was matched against.

## Privacy

| Topic | What to expect |
| --- | --- |
| Target contact | Never scans, probes or connects to anything you paste. Shodan and the resolver answer from data they already hold. |
| Outbound connections | None until you turn a lookup on. Then only `internetdb.shodan.io` or `api.shodan.io`, and `cloudflare-dns.com` or `dns.google`. The Content-Security-Policy in `index.html` makes the browser refuse anything else, so even a bug can't reach your hosts. |
| What leaves the browser | With Shodan or reverse DNS on, the addresses being looked up go to that service. Nothing else. |
| Reference data | Bundled in `data/`, never downloaded by the page. |
| API key | Held in the page only, or in this browser's local storage if you tick Remember. Never written into the export. |
| Terms | InternetDB is free for non-commercial use: fine inside a company, not for a paid product. With a key, your Shodan plan's terms apply. |

Every numeric bound is listed in [Configured limits](docs/LIMITS.md).

## Updating

The bundled lists in `data/` are refreshed every Monday by
[`.github/workflows/update-ranges.yml`](.github/workflows/update-ranges.yml), which commits only
when something changed; run it from the Actions tab any time. To refresh by hand:

```sh
node scripts/update-ranges.js                       # download every list
node scripts/update-ranges.js --aws ip-ranges.json  # or use saved files: --azure, --azure-gov, --gcp, --kev
```

A list that can't be downloaded keeps its previous copy. The page warns when a bundled list is more
than 30 days old, and when a cloud's list is missing.

## Documentation

| Doc | Covers |
| --- | --- |
| [Methods](docs/METHODS.md) | Matching, exposure levels, KEV, misconfiguration rules, government priority, what the tool cannot establish |
| [Configured limits](docs/LIMITS.md) | Every numeric bound in one table |
| [Troubleshooting](docs/TROUBLESHOOTING.md) | Lookups that fail, missing clouds, stale lists |
| [Development](DEVELOPMENT.md) | Code layout, tests, refreshing the data |
| [Changelog](CHANGELOG.md) | Notable changes |

Screenshots in this README use fabricated Shodan and DNS answers.
