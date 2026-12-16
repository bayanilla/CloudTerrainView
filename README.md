# CloudTerrainView

Paste in your IP space and see which of it sits inside AWS US East, US West or GovCloud, with the region, border group and AWS service for each hit. Export the results to CSV.

It's passive. The page reads AWS's public [ip-ranges.json](https://ip-ranges.amazonaws.com/ip-ranges.json) and does the matching in your browser. Nothing is sent to your hosts, your AWS accounts, or anywhere else.

## Using it

1. Open `index.html` in a browser (double-click works, no install).
2. The page pulls AWS's current range list. If your network blocks that, download `ip-ranges.json` from the link on the page and load it with **Load a saved ip-ranges.json**.
3. Paste your IPs in the box and press **Check** (or Ctrl/Cmd+Enter).
4. **Export CSV** saves the table, stamped with the date of the AWS list it was checked against.

The box takes whatever you have: one per line, comma or semicolon separated, a column copied out of a spreadsheet (headers are skipped), single IPs, CIDRs (`10.0.0.0/24`), ranges (`10.0.0.1-10.0.0.50`, spaces optional), and defanged addresses (`10[.]0[.]0[.]1`). Anything it can't use is listed under the box so nothing disappears silently.

## What the results mean

| Match | Meaning |
|---|---|
| Inside AWS range | The whole entry falls inside a published AWS prefix |
| Partly in AWS range | The entry overlaps an AWS prefix but also covers addresses outside it |
| No match | Not in any AWS prefix for the regions you selected |

"AWS services" leaves out the catch-all `AMAZON` tag unless it's the only one, so prefixes tagged `EC2` stand out.

## Not done yet

- IPv6 (flagged under the box, not checked)
- Reverse DNS, to spot assets that only answer to a generic EC2 hostname
- Shodan lookup

## Development

No build step. The logic is plain JavaScript in `src/`, one module per job:

- `ipv4.js`: address and CIDR math
- `input.js`: the forgiving paste parser
- `aws.js`: loading and matching AWS ranges
- `csv.js`: CSV export (formula-safe for Excel)
- `app.js`: page wiring only

Run the tests with Node 18 or later:

```
npm test
```
