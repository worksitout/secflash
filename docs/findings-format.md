# Findings format

Every checker (headers, email DNS, speed, page visit, key scan, Nuclei, ZAP, the code scan,
the privacy checks and the rest) turns its result into this one shape. The dashboard, alerts, reports
and the MCP server all read the same rows, so they never disagree.

Code: `core/findings.py` (the shape) and `api/app/services/findings.py` (storing it).

## A finding

| Field | What it is |
|---|---|
| `check_id` | Stable id of the finding type, `<source>.<what>`, e.g. `headers.hsts_missing`, `email.dmarc_none`. The explanation library (after v1) is keyed by it. |
| `category` | One of `speed`, `security`, `privacy`, `uptime`, `email`, `scripts`, `code`, `store`, `re`. The Issues filter uses it. |
| `severity` | `critical` (fix now), `medium` (fix soon), `info` (good to know), `ok` (passing). Checkers may return `ok` items; they are not stored as issues. |
| `title` | One short line, e.g. "Missing HSTS header". |
| `location` | What it is about: a URL, a host, or a DNS record name. |
| `summary` | One or two plain sentences. |
| `evidence` | JSON with what the checker saw (header values, the record, the matched file and line). Never a full secret: keys keep the first and last 4 characters only. |
| `fix` | How to fix it, plain text, may contain a config snippet. |

Stored rows add: `app_id`, `scan_id` (last scan that saw it), `source` (the check kind that
produced it; re-check re-runs this), `status` (`open`, `fixed`, `ignored`, `expected`,
`snoozed`), `ignored_reason`, `first_seen`, `last_seen`, `fixed_at`, `manual_fixed` (a person
marked it fixed; the next scan of its check confirms or reopens it), `assignee_id`, and a
timeline in `finding_events` (`first_seen`, `fixed`, `came_back`, `ignored`, `unignored`,
`marked_fixed`, `marked_expected`, `reopened`, `snoozed`, `woke`, `address_changed`).

## Confidence

Severity says how bad a finding is if it is true. Confidence says how sure SecFlash is that
it is true. It never changes severity or a score. Code: `core/confidence.py` (rules in
`core/confidence_rules.py`). No AI model and no points: each kind of finding has an ordered
list of rules over what the scans store, and the first rule that matches decides.

| Field | What it is |
|---|---|
| `confidence` | `proven`, `strong`, `plausible` or `weak`. Stored on the row as 4, 3, 2, 1; the API sends the word. A row no rule has read yet counts as `plausible`. |
| `confidence_reason` | Why, in one line. |
| `confidence_hint` | What is missing for a higher level. Empty when nothing recorded could raise it. |

Lists are ordered most severe first and, within one severity, most confident first.

## Snooze

Snooze hides an open finding until a day, then opens it again by itself. Code:
`api/app/services/snooze.py`.

- The row gets status `snoozed`, with `snoozed_until` and `snooze_reason` (optional).
- While snoozed it is left out of open lists, scores, counts and alerts, like an ignored one.
  Nothing is closed in an issue tracker for it.
- When the day comes the status goes back to `open`, with a `woke` event.
- A scan that finds it at a higher severity wakes it at once, as "got worse".
- Uptime findings can't be snoozed, and a snooze lasts a year at most.

## Identity

A finding is identified by `sha256(app_id | check_id | location)`. The same problem on
the same page is one row for its whole life, however many scans see it.

## Life cycle

When a check finishes for an app, it reports every problem it saw:

- not seen before → new row, status `open`, event `first_seen`, a "new issue" event.
- seen again while `open` → `last_seen` and evidence updated.
- seen again while `fixed` → back to `open`, event `came_back`.
- an `open` row from the same source that wasn't reported → `fixed`, event `fixed`.
- `ignored`, `expected` and `snoozed` rows stay that way; their evidence still updates. Not being
  reported doesn't mark them fixed, and being reported again isn't "came back".

Server audit and Cloud findings aren't rows here: they are JSON lists rebuilt on each run,
so "Mark as expected" on one lives in `expected_items`, keyed by scope (`server:<id>` or
`cloud:<provider>`), `check_id` and `location`. Their SF code (`SF-SRV`, `SF-CLD`) is
worked out from `check_id` when the API sends them, as it is for rows.

A check that crashed or couldn't finish reports nothing, so nothing is marked fixed by
mistake. Checks that only looked at part of an app pass a `scope_prefix` so findings
elsewhere aren't marked fixed.

A row another check of the same scan already saw is never marked fixed by that scan (ZAP baseline
and full share the source `zap`; the later run not seeing an issue doesn't undo the earlier one
seeing it). Across scans, a ZAP baseline (passive only) closes only passive findings; a full run
closes both. Each ZAP finding's evidence says which it is (`scan_type`: `passive` or `active`).
ZAP alerts it marked false positive (confidence 0) are dropped; low-confidence ones (1) are capped
at `info` and carry `possible: true`, which the dashboard shows as a "Possible" label.

## Passing items

Findings hold problems only. What a check saw in full (headers present, DNS records,
uptime status) is kept in `check_results` (one row per check run), so pages can show
passing items next to the issues.
