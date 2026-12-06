# Nuclei settings

- `allowed-tags.txt`: the only template tags SecFlash runs (Agent rule 15). Adding a tag
  needs the owner's OK.
- `excluded-tags.txt`: tags that are always excluded, even if a template also carries an
  allowed tag (attack, brute-force, CVE exploit and out-of-band templates).
- `manual-tags.txt` and `manual-excluded-tags.txt`: the one manual exception, below. Nothing
  else reads them.
- `templates/`: our own extra templates (none yet; exposed files are checked in Python by
  `worker/jobs/security/exposed.py` with soft-404 handling).

The worker runs Nuclei with: the tags above, `-ept headless,code,javascript,file,workflow`,
`-no-interactsh` (no out-of-band callbacks), `-restrict-local-network-access` (except with
the dev-only switch), same-host redirects only, 10 requests per second, and no update
checks. A fixed nuclei-templates release (10.5.0, checked against its published SHA-256) is
baked into the worker image; after install the worker refreshes it weekly with `nuclei -ut`
(`worker/maintenance.py`), so a running install moves on to newer templates by itself.

Takeover (SF-SEC-308) uses the `takeover` tag from `allowed-tags.txt` on the subdomains the attack
surface check found, with the same exclusions, inside that job (`worker/jobs/takeover.py`).

## Approved exception: `kev`, manual only

The owner approved the `kev` tag on 2026-11-07 under rule 15, for
`worker/jobs/security/kev_check.py` only: a person starts it in the dashboard, after the
attack-style warning. It never runs on a schedule, over MCP, from a deploy hook or from a one-click
re-check. `kev` stays out of `allowed-tags.txt` on purpose: the exposed-files check runs on
schedules and can be started over MCP, and in nuclei-templates 10.5.0 one `kev` template has no
`cve` tag, so the exclusion list alone wouldn't keep it out.

How the lists combine (Nuclei's `TagFilter.Match`, checked in the v3.4.10 source): a template is
refused when **any** of its tags is in `-etags`, and that is checked before `-tags`. So
`-tags kev` with today's `excluded-tags.txt` runs almost nothing (1 of 525 in release 10.5.0):
524 kev templates carry `cve`, 310 `rce`. `-itags` would lift a refusal for the whole run, so we
don't use it. The manual check passes its own `-etags` instead: `excluded-tags.txt` without `cve`,
`rce`, `sqli`, `xss`, `lfi`, `ssrf` and `injection`.

In release 10.5.0 that runs 338 of the 525 `kev` templates: HTTP only (`-pt http`, because other
protocols reach ports the SSRF guard never approved), and without those tagged `intrusive`, `dos`,
`oast`, `fuzz` and the like. So a clean run means "none of these tests matched", not "no known
hole". The weekly template refresh changes these numbers.

Time and memory for a real run have **not** been measured yet: the binary wasn't on the machine
that built this. The run is capped at 15 minutes at 10 requests a second (at most 9,000 requests)
with `GOMEMLIMIT=1024MiB`, a soft ceiling. Measure one before trusting those caps on a 4 GB box.
