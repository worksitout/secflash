# CDN, firewall service and cloud address ranges

`ranges.json` is made from `sources_data.json` of
[cdncheck](https://github.com/projectdiscovery/cdncheck) by ProjectDiscovery, Inc. (MIT, see
`LICENSE.md`). **It is changed from the original:** the address ranges of the `cdn`, `waf` and
`cloud` lists are merged per provider; the CNAME list and the Go library are not used.

- Commit: `3f0345385f2272ec34a6a75ef306a60161795593` (2026-11-26)
- SHA-256 of the file read: `3a4b7b095ac69f657b727acea82184f79e67c162e94754fd2587fb77a21ec5ae`

`worker/jobs/cdn_ranges.py` reads it for the attack surface check. A scan never downloads it. The
providers change their ranges now and then, so refresh it every few months.

## Refreshing it

1. Check that `LICENSE.md` on the repo's `main` branch is still MIT.
2. Download `sources_data.json` into a new empty folder and run
   `python -I scripts/build_label_data.py <the cookie CSV> <sources_data.json>`.
3. Put the new commit and SHA-256 here.
