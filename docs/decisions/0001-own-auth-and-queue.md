# Own login code and own job queue instead of fastapi-users and Procrastinate

Date: 2026-10-07. Status: decided during the v1 build (overnight run), owner to confirm.

## Login

The install list named fastapi-users. v1 uses about 300 lines of our own code instead
(`api/app/security/`): argon2 passwords (argon2-cffi), TOTP codes (pyotp), sessions as
random tokens stored hashed in Postgres and sent in an HTTP-only, Secure, SameSite=Strict
cookie, and the login limit (5 failed tries in 15 minutes locks that account and that IP
for 15 minutes) kept in a `login_attempts` table.

Why: fastapi-users needs the async SQLAlchemy stack and has no built-in two-factor, and
our rules (two-factor always required, no public sign-up, invite links only) would mean
fighting its defaults. The limit is per account and per IP and must survive a restart,
which a database table does and slowapi's in-memory store doesn't.

## Job queue

The plan allowed "Procrastinate, or a small own queue using SKIP LOCKED". v1 uses the
small own queue (`worker/queue.py`, about 120 lines): one `jobs` table, claims with
`FOR UPDATE SKIP LOCKED`, an advisory lock so only one heavy job (Chromium, ZAP) runs at
a time, retries, and a reaper for jobs whose worker died.

Why: the one-heavy-job rule is easy to state in our own claim query, and it is one less
dependency to licence-check.
