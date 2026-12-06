# Cookie names

`cookies.json` is made from `open-cookie-database.csv` of the
[Open Cookie Database](https://github.com/jkwakman/Open-Cookie-Database) by Jack Kwakman and
contributors (Apache-2.0, see `LICENSE`). **It is changed from the original:** only four columns
are kept for each cookie (the name, the product that sets it, its purpose, the company in charge),
split into exact names and name prefixes (the CSV's "Wildcard match" column).

- Commit: `7786335566460016f07a50705a92fc781c976f6f` (2026-11-06)
- SHA-256 of the CSV read: `ed4836ea285719d77c7340582be68d355f7358edded50e6b96bb3139fc0eb8c0`

`worker/jobs/cookie_names.py` reads it for the cookie findings and the Cookies table. A scan never
downloads it.

## Refreshing it

1. Check that `LICENSE` on the repo's `master` branch is still Apache-2.0.
2. Download `open-cookie-database.csv` into a new empty folder and run
   `python -I scripts/build_label_data.py <the CSV> <cdncheck's sources_data.json>` (it rebuilds
   both data files; see `worker/data/cdncheck/README.md`).
3. Put the new commit and SHA-256 here.
