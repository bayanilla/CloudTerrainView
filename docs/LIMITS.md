# Configured limits

Numeric bounds in one place. Each row names where the value is set; change it there.

| Boundary | Limit | Meaning | Set in |
| --- | ---: | --- | --- |
| Lookups per check | 4,096 | addresses sent to Shodan and reverse DNS per **Check**; blocks that would go over are skipped and counted | `src/rdns-plan.js` |
| Block size | 256 | addresses in one entry's block that get expanded for lookups (a /24, or a /120 in IPv6) | `src/rdns-plan.js` |
| Shodan InternetDB | 2 at a time, 8 s | concurrent lookups and timeout without a key | `src/shodan.js` |
| Shodan API | 1 a second, 10 s | spacing and timeout with a key, Shodan's usual rate limit | `src/shodan.js` |
| Reverse DNS | 8 at a time, 5 s | concurrent PTR lookups and timeout | `src/rdns.js` |
| Table rows | 500 | rows drawn at once; **Show more** adds 2,000, **Show all** draws every row. The export always has every row | `src/app.js` |
| Most exposed hosts | 10 | hosts in the summary before **Show all** | `index.html` |
| Stale reference data | 30 days | age of a bundled list before the page warns | `src/app.js` |
| Banner text | 2,000 characters | of each Shodan banner kept for misconfiguration checks | `src/shodan.js` |
| Data refresh | weekly | Monday 06:17 UTC, plus on demand | `.github/workflows/update-ranges.yml` |
