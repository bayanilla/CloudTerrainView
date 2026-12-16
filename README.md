# CloudTerrainView

Paste in your IP space and see which of it sits inside AWS US East, US West or GovCloud, with the region, border group and AWS service for each hit. Export the results to CSV.

It's passive. The page reads AWS's public [ip-ranges.json](https://ip-ranges.amazonaws.com/ip-ranges.json) and does the matching in your browser. Nothing is sent to your hosts or your AWS accounts. Your addresses stay in the browser unless you turn on reverse DNS or Shodan (below), which send the AWS matches to the public DNS resolver you pick or to Shodan.

## Using it

1. Open `index.html` in a browser (double-click works, no install).
2. The page tries to pull AWS's current range list. AWS may not allow browsers to fetch it directly (CORS), and some networks block it, so expect to use the fallback: download `ip-ranges.json` from the link on the page and load it with **Load a saved ip-ranges.json**. Either way the date of the list is shown and stamped into the export.
3. Paste your IPs in the box and press **Check** (or Ctrl/Cmd+Enter).
4. **Export CSV** saves the table, stamped with the date of the AWS list it was checked against.

The box takes whatever you have: one per line, comma or semicolon separated, a column copied out of a spreadsheet (headers are skipped), single IPs, CIDRs (`10.0.0.0/24`, `2600:1f18::/36`), ranges (`10.0.0.1-10.0.0.50`, spaces optional), and defanged addresses (`10[.]0[.]0[.]1`, `2600[:]1f18[::]1`). IPv6 can be compressed or full, bracketed (`[2600::1]`), carry a zone id (`fe80::1%eth0`, the zone is dropped) or an IPv4 tail (`::ffff:3.80.0.1`). Anything it can't use is listed under the box so nothing disappears silently.

IPv6 entries are only checked against AWS's IPv6 prefixes, IPv4 only against IPv4. IPv6 blocks are huge, so the Addresses column shows big CIDR-sized counts as a power of two (`2^96` for a /32).

## What the results mean

| Match | Meaning |
|---|---|
| Inside AWS range | The whole entry falls inside a published AWS prefix |
| Partly in AWS range | The entry overlaps an AWS prefix but also covers addresses outside it |
| No match | Not in any AWS prefix for the regions you selected |

"AWS services" leaves out the catch-all `AMAZON` tag unless it's the only one, so prefixes tagged `EC2` stand out.

## Reverse DNS (optional, off by default)

The point is to find AWS resources somebody stood up without a proper domain. Those only answer to AWS's default EC2 name, like `ec2-3-80-12-4.compute-1.amazonaws.com` or `ec2-15-200-1-10.us-gov-west-1.compute.amazonaws.com`.

Tick **Look up PTR hostnames** before pressing **Check** and pick a resolver (Cloudflare or Google Public DNS). The page asks that resolver for each address's PTR record over DNS-over-HTTPS.

- **Who sees what:** the resolver sees every address that's looked up. Your hosts are never contacted (no ping, no port, no HTTP).
- **What gets looked up:** only addresses inside a matched AWS prefix. "No match" rows never are.
- **Limits:** blocks of more than 256 addresses (a /24, or a /120 in IPv6) aren't expanded. A check looks up at most 1,024 addresses: a block that would go over is skipped, and smaller ones after it still fit. Each skipped row says why, and the status line counts them. Six lookups run at a time with a 5 second timeout, and **Stop lookups** ends a run early.
- **Results:** one row per looked-up IP under its entry, with **IP**, **PTR hostname** and **Hostname type** columns, which also go into the CSV:

| Hostname type | Meaning |
|---|---|
| Generic EC2 hostname | AWS's default `ec2-…compute…amazonaws.com` name. This is the headline finding, highlighted in the table and counted in its own chip |
| AWS service hostname | Another AWS-owned name (CloudFront, S3, other `amazonaws.com`) |
| Custom hostname | A name someone set, usually the client's own domain |
| No PTR | The resolver says there's no PTR record |
| Lookup failed | Timeout, resolver error or network error. The status line gives the reasons |
| Not looked up: … | Skipped (more than 256 addresses, over the lookup limit, or stopped) |

## Shodan (optional, off by default)

Tick **Look up open ports and known CVEs on Shodan** before pressing **Check**.

- **Without a key** the page asks Shodan's free [InternetDB](https://internetdb.shodan.io) about each address. Two lookups run at a time with an 8 second timeout.
- **With your own Shodan API key** (paste it in **Shodan API key**) it uses the Shodan API's host lookup instead, which adds the organisation and when Shodan last saw the host. Lookups run one a second, Shodan's usual API rate limit, so 300 addresses take about five minutes. A rejected key (HTTP 401 or 403) stops the run and says so.
- **The key** only goes to `api.shodan.io`, never into the table or the export. It's forgotten when you close the page unless you tick **Remember in this browser**, which keeps it in this browser's local storage until you untick it.

- **Who sees what:** Shodan sees every address that's looked up. It answers from data it already collected, so your hosts are never contacted.
- **What gets looked up and limits:** the same addresses as reverse DNS (only AWS matches, blocks up to 256 addresses, at most 1,024 per check). **Stop lookups** ends both.
- **Terms:** Shodan offers InternetDB free for non-commercial use: fine inside a company, not for building a paid product. With a key, your Shodan plan's terms apply.
- **Results:** one row per looked-up IP (shared with reverse DNS when both are on), with these columns, which also go into the CSV:

| Column | Meaning |
|---|---|
| Shodan | `Open ports`, `No open ports`, `Not in Shodan` (InternetDB has no record), `Lookup failed: …` or `Not looked up: …` |
| Open ports | Ports Shodan has seen open, space separated |
| Known CVEs | CVEs Shodan associates with the host. Shodan lists both verified and unverified ones, so treat them as leads |
| Shodan tags | Shodan's labels, like `cloud`, `vpn` or `self-signed` |
| Shodan hostnames | Names Shodan has seen for the address (reverse DNS and certificates) |
| Shodan org | With a key only: the organisation Shodan lists for the address |
| Shodan last seen | With a key only: the date Shodan last updated the host |

The totals add chips for addresses with open ports (always shown) and with known CVEs. Once Shodan has run, **Only show addresses Shodan has a record of** narrows the table and the CSV export to addresses Shodan returned data for (with or without open ports), dropping ones that are not in Shodan, failed, weren't looked up or aren't in AWS. The chips still count everything. InternetDB is refreshed weekly, so it can lag behind what's live.

## Passive by construction

The page carries a Content-Security-Policy that only lets it connect to `ip-ranges.amazonaws.com`, `cloudflare-dns.com`, `dns.google`, `internetdb.shodan.io` and `api.shodan.io`, and blocks images, frames and plugins. So even a bug can't make it reach the client's hosts: the browser refuses.

## Development

No build step. The logic is plain JavaScript in `src/`, one module per job:

- `ip.js`: address and CIDR math for IPv4 and IPv6
- `input.js`: the forgiving paste parser
- `aws.js`: loading and matching AWS ranges
- `csv.js`: CSV export (formula-safe for Excel)
- `lookup.js`: the shared rate-limited lookup runner and fetch-with-timeout (the fetch function is passed in, so tests need no network)
- `rdns.js`: reverse names, PTR hostname classification and DoH reply parsing
- `shodan.js`: Shodan lookups (InternetDB without a key, the Shodan API with one) and reply parsing
- `rdns-plan.js`: which matched addresses to look up (lookup cap, 256-address block limit) and flattening reverse DNS and Shodan answers back into rows
- `app.js`: page wiring only

Run the tests with Node 18 or later:

```
npm test
```
