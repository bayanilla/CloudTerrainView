# Development and verification

No build step and no dependencies. The page is `index.html`, `styles.css`, plain JavaScript in
`src/` and the bundled data in `data/`. Every `src/` module also loads in Node for the tests.

Run the tests with Node 18 or later:

```sh
npm test
```

They use hand-made fixtures in `test/fixtures/` and the bundled data, and never touch the network.

## Code layout

| Module | Job |
| --- | --- |
| `src/ip.js` | Address and CIDR math for IPv4 and IPv6 |
| `src/input.js` | The forgiving paste parser |
| `src/providers.js` | Reading AWS, Azure, Azure Government and Google Cloud range files into one shape; region groups; the compact bundled form |
| `src/ranges.js` | Indexing every prefix and matching entries against them |
| `src/csv.js` | CSV export (formula-safe for Excel) |
| `src/lookup.js` | The shared rate-limited lookup runner and fetch-with-timeout (the fetch function is passed in, so tests need no network) |
| `src/rdns.js` | Reverse names, PTR hostname classification and DoH reply parsing |
| `src/shodan.js` | Shodan lookups (InternetDB, or the API with a key) and reply parsing |
| `src/kev.js` | The CISA KEV catalog |
| `src/misconfig.js` | Misconfiguration rules over Shodan's titles and banners |
| `src/exposure.js` | Risky ports, exposure levels and the ranked summary |
| `src/gov.js` | Government hostname suffixes |
| `src/rdns-plan.js` | Which addresses to look up, and flattening answers back into rows |
| `src/app.js` | Page wiring only |

## Reference data

`data/ranges.js` and `data/kev.js` are generated; don't edit them by hand.

```sh
node scripts/update-ranges.js                    # download AWS, Azure, Azure Government, Google Cloud and CISA KEV
node scripts/update-ranges.js --gcp cloud.json   # use a saved file for one source (--aws, --azure, --azure-gov, --gcp, --kev)
```

Sources: `ip-ranges.amazonaws.com`, Microsoft's download pages for the Azure service tags (the file
name changes weekly, so the script reads the link from the page), `www.gstatic.com/ipranges/cloud.json`
and `raw.githubusercontent.com/cisagov/kev-data`. A source that fails keeps its previous copy and
the script exits with code 2. `.github/workflows/update-ranges.yml` runs it every Monday and commits
any change; `.github/workflows/test.yml` runs the tests on every push and pull request.

## Rules for changes

- **Passive only.** Nothing may contact the hosts being checked. Every outbound host must be in the
  Content-Security-Policy in `index.html`, and the reference data is bundled, never fetched by the
  page.
- Lookups stay opt-in, and the page says which service sees the addresses.
- Anything skipped or not understood is reported, never dropped silently.
