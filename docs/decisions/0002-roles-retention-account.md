# Roles, data retention and account self-service

Date: 2026-10-17. Status: decided by the owner on 2026-10-17; the per-block and per-table
details below were decided while building and are the owner's to change.

## Roles: Admin and Member

`users.is_admin` holds the role. Several admins are allowed, any admin promotes or demotes,
and the last admin can't be demoted, removed or remove themselves (`app.services.roles`
counts admins under a row lock, so two admins demoting each other at once can't both win).
There is no user cap; the docs say a handful of people suits one small server.

The API enforces every rule (`app.deps.admin_user`, alias `require_admin`, and
`app.services.roles.check_member_fields` inside the routes that are partly open). The
dashboard hides or locks what a member can't use and says "Admins only".
`tests/test_roles.py` walks every route that depends on `admin_user` and asserts a member
gets 403, so a new admin-only route is covered without listing it.

| Area | Member | Admin |
|---|---|---|
| See apps, issues, scans, reports, servers, alerts, activity log | yes | yes |
| Add apps and servers; add and rename projects | yes | yes |
| Start scans and re-checks; cancel and retry any scan | yes | yes |
| Ignore, reopen, mark fixed (one or bulk) | yes | yes |
| Export issues, logs, reports | yes | yes |
| Mark alerts seen | yes | yes |
| Delete apps, servers, projects, scans | no | yes |
| Approve or reject pending apps | no | yes |
| Pause and resume monitoring | no | yes |
| Users and invites (invite, revoke, resend, roles, remove) | no | yes |
| Integrations and keys, Luna settings, test alerts | no | yes |
| Alert settings (which kinds are on) | no | yes |
| Own MCP tokens (capped at what a member may do) | yes | yes |
| Everyone's MCP tokens; answering Ask first approvals | no | yes |

### App settings, per block

| Block | Member |
|---|---|
| General: Name and address | yes (the name; the address can't change) |
| General: Project | yes |
| General: Monitoring (pause) | no |
| Scanning: Schedule and ports | no: the ports widen what the SSRF guard lets through |
| Scanning: Pages to scan | no |
| Scanning: Scan scope | no |
| Scanning: Repo, Repo scope | no: uses the install's GitHub token |
| Scanning: API files | no: says where ZAP sends attacks |
| Scanning: Load test defaults | no |
| Test login | no: a stored password |
| Email and domain: DKIM selectors | yes: only adds DNS lookups of the app's own domain |
| Danger zone: Delete app | no |

Servers: a member may rename one; the SSH port and audit schedule are admin only.

### MCP tokens are capped by their person

`mcp_tokens.created_by` (migration 0026; older tokens go to the first admin) is the person a
token belongs to, also for OAuth sign-ins (whoever approved the consent page). On every call the
token's claims carry that person's role now, so demoting someone limits their tokens at once and
removing them revokes their tokens. A member's token never runs the admin-only tools
(`update_app_settings`: schedule and scan scope are admin-only blocks; `send_test_alert`: alert
channels are admin only), and `update_alerts` refuses a member's token turning kinds on or off
(alert settings are admin only; marking seen is open). The tools are hidden from tools/list and
refused when called, whatever the token's modes say. Ask first: only an admin answers, and the
approved call runs as the token with its person's role at that moment, so an admin's yes never
lifts a member's limits.

## Data retention

Settings → General (admins only): raw scan data is kept 30, 90 (default), 180 or 365 days, or
forever (the page warns the database then keeps growing). Stored as the `retention_days`
setting; `app.services.retention` holds the rules, `worker.maintenance.prune_old_data` does the
work once a day (`daily_cleanup`, from the worker's housekeeping), 500 rows per statement with a
commit after each, and records when and what in `retention_last_cleanup` for the page.

| Table | What goes once older than the window | What stays |
|---|---|---|
| `check_results` | the raw JSON a check saw | the newest row per app and check (pages read it), however old |
| `jobs` | jobs outside a scan (alert sends, Luna, server audits), finished | a scan's job rows, with `payload` emptied and `last_error` cut to its first line, so an old report still lists what ran and why it failed |
| `server_audits` | `data` (the raw audit output) | the row, its findings, and the newest audit per server in full |
| `luna_texts` | finding explanations not updated in the window, and failed rows | report texts (part of the report) |
| `alerts` | alerts marked seen | unread alerts |
| `events` | every entry older than the window | |
| `mcp_approvals` | answered and expired requests (arguments, results) | pending and running ones |

Always kept: `findings`, `finding_events`, `scans` (summaries and stored report scores),
`speed_runs` (the speed trend), apps, servers, projects, users, settings.

Fixed, whatever the setting (forever too): `user_sessions` a day after they expire,
`login_attempts` after 30 days (the lockout needs 15 minutes), `invites` 30 days after use or
expiry, `mcp_oauth_requests` a day after expiry. The script cache (`prune_js_cache`) and HAR files
keep their fixed 7 days; SecFlash writes no HAR files yet.

Tests: `tests/test_retention.py` builds rows with old timestamps and runs the cleanup with a
moved clock.

## Account self-service

`api/app/routes/account.py` (Settings → Account). Every step locks the person's row, checks the
login lockout first and records a wrong answer as a failed attempt (5 in 15 minutes lock the
account and the IP), like the login.

- **Password**: current password, then the new one (12+ characters, refused if HIBP has seen it).
  Every other session ends; the current one stays.
- **Email**: the password first. With a mail server in Integrations, a link to the new address
  (an encrypted token naming the person, the old and new address, valid an hour; at most 3 an
  hour), sent by the worker as an `account_email` job that forgets the link once sent. The link
  only works while logged in as that person, and dies once the email changed. Without a mail
  server, a current authenticator code confirms the change at once.
- **Two-factor to a new phone**: password and a current code, then a new secret (sealed for this
  person, 15 minutes) and a code from the new app. The old secret is replaced and new recovery
  codes are shown once. There is no route that turns two-factor off (a test checks the route list).

## Invites, sessions and who did what

- **Invites** (`api/app/routes/users.py`): the role is picked when making one. Settings → Users
  lists every unused invite (also expired ones, until the cleanup removes them 30 days on) with
  its role, maker, creation and expiry. Resend puts a new token and a fresh 7 days on the same
  row, so the old link dies; Revoke deletes the row.
- **Sessions** (`api/app/routes/sessions.py`, migration 0027): each session keeps its User-Agent
  (shown as browser and OS by a few plain patterns, `app/security/user_agents.py`), the address it
  was last used from and `last_seen_at` (written by `current_user`, at most once a minute). You
  can end one of your other sessions or all of them; ending the one in use is refused (use Log
  out). An admin ends all sessions of someone else (not their MCP tokens: those are revoked on the
  MCP page, or when the person is removed).
- **Who did what**: `events.user_id` and `events.user_name` (migration 0027). `current_user` puts
  the person on the database session (`app.services.actor`), MCP calls put the token's person
  there, and `log_event` copies it onto every event by a person or an MCP token. Logs shows the
  name per entry and filters by person (`GET /api/events?user_id=`, the list from
  `/api/events/people`); the CSV/JSON export has a `user_name` column. A removed person's entries
  keep their email.
