# Troubleshooting

- [Shodan or reverse DNS lookups fail](#shodan-or-reverse-dns-lookups-fail)
- [A cloud shows "Not loaded"](#a-cloud-shows-not-loaded)
- [The page says a list is old](#the-page-says-a-list-is-old)
- [Misconfigurations say they need a key](#misconfigurations-say-they-need-a-key)

## Shodan or reverse DNS lookups fail

The status line under the totals gives the reason.

- **Network error:** a proxy or firewall blocks `internetdb.shodan.io`, `api.shodan.io`,
  `cloudflare-dns.com` or `dns.google`. Try the other resolver, or ask for the host to be allowed.
- **Rate limited (HTTP 429):** Shodan is throttling. Check fewer addresses, wait, or use an API key.
- **Invalid API key (HTTP 401) / API key not allowed (HTTP 403):** the run stops; check the key and
  your plan.
- **Timed out:** the service was slow. Check again; addresses already answered are not cached, so a
  smaller paste is quicker.

## A cloud shows "Not loaded"

Its list is not in `data/ranges.js`. Save the provider's file (links on the page) and load it with
**Load saved lists**, or run `node scripts/update-ranges.js` (see [Development](../DEVELOPMENT.md)).
Until then, addresses in that cloud show as **No match**.

## The page says a list is old

A bundled list is more than 30 days old, usually because the weekly workflow could not run or
failed. Check the **Update reference data** workflow in the repository's Actions tab, run it, or load
a fresh copy of the file.

## Misconfigurations say they need a key

InternetDB returns ports, CVEs and tags but no page titles or banners. Paste a Shodan API key to
turn the misconfiguration checks on.
