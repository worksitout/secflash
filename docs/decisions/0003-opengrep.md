# Opengrep for the code scan

Date: 2026-11-07. Status: decided by the owner on 2026-11-07. Reverses the 2026-10-17 decision
to keep Semgrep CE and Opengrep out because the engine is LGPL-2.1.

## Why it changed

Bandit, ESLint and gosec look at one line or call at a time. They can say "this SQL is built from
strings", not "this value came from the request". Following a value from the request to a
dangerous call is what makes a code scan strong, and no permissive engine does it well for
JavaScript, TypeScript and Python. LGPL-2.1 only asks for something if you link, change or ship
the library. Running it as a separate program, unchanged, as we already do with git, Lynis and
AIDE, leaves SecFlash's own licence alone, including if the source is closed later.

## The limits that come with it

- **Separate, unmodified program.** Never linked, patched or copied. The worker's Dockerfile
  downloads the release binary from Opengrep at build time, pinned by version and SHA-256, so a
  user's own build fetches it from Opengrep; we don't ship it. `NOTICE.md`
  carries the licence and the source link.
- **Only our own rules.** Written from framework docs and our own samples. Semgrep's rules licence
  forbids distributing any portion, so nothing from `semgrep-rules`, `opengrep-rules`, Trail of
  Bits, GitLab's `rules/gitlab` or `rules/lgpl-cc`, or JetBrains' `jetbrains/` folder is opened,
  copied or adapted. Ours are MIT, in `infra/code-patterns/opengrep/`.
- **No source text stored.** The output quotes code, so only the rule id, file and line are read,
  plus the file and line of each step on the data's path (`flow.py`), never the code beside it.
- **A repo can't switch a check off.** See `opengrep_args` in `worker/jobs/code_patterns/opengrep_run.py`.
- **One file at a time** until 2026-11-19: `--taint-intrafile` only, because the cross-file engine
  was an alpha. Opengrep 2.0.0 (13 November 2026) released it, and the upgrade was approved: the
  runner now also passes `--enable-interfile --project-root .` and every rule carries
  `options.taint_interfile: true`. A run that can't afford it is done again one file at a time.
- **Nothing phones home.** At v1.33.1 the CLI had no metrics code and `--disable-version-check` was
  passed; 2.0.0 dropped that flag ("Opengrep never contacts a server to compare versions", its
  `Scan_CLI.ml`). Rules come from a local folder. CI checks it: the benchmark workflow runs Opengrep
  under strace and fails on any network connection.

## Numbers

`.github/workflows/code-scan-benchmark.yml` measures it.
