"""Supabase, who can get in: organisation members without multi-factor login, and a project's
sign-up and password settings (email confirmation off, short passwords, no leaked-password check,
no captcha). The auth settings answer carries secrets, so only the fields named in AUTH_FIELDS are
ever taken from it. A member is an id and a count: never a name or an email address. Each part
needs its own permission: without it that part says so and the rest runs.

Uses: worker.jobs.cloud (base, people). Used by: worker.jobs.cloud.supabase.
"""

from functools import partial
from typing import Any

import httpx

from core.findings import FindingIn, Severity
from worker.jobs.cloud.base import Skipped, finding, get_json
from worker.jobs.cloud.people import no_second_factor

AUTH_FIELDS = (
    "mailer_autoconfirm",
    "external_email_enabled",
    "disable_signup",
    "password_min_length",
    "password_hibp_enabled",
    "security_captcha_enabled",
)
MIN_PASSWORD = 8
LEAKED_ADVISOR = "auth_leaked_password_protection"
SETTINGS = "under Authentication, Sign In / Providers"


def _auth_settings(client: httpx.Client, ref: Any) -> dict[str, Any]:
    answer = get_json(client, f"projects/{ref}/config/auth")
    return {field: answer.get(field) for field in AUTH_FIELDS}


def _auth_findings(
    project: str, ref: Any, auth: dict[str, Any], advisors: set[str]
) -> list[FindingIn]:
    """`advisors` names what Supabase's own advisor already said about this project, so the
    leaked-password check isn't reported twice."""
    place = f"supabase:{project}"
    out: list[FindingIn] = []
    signups = auth.get("external_email_enabled") is not False and not auth.get("disable_signup")
    if auth.get("mailer_autoconfirm") is True and signups:
        out.append(
            finding(
                f"cloud.supabase.email_unconfirmed.{ref}",
                Severity.medium,
                f"{project}: sign-ups skip email confirmation",
                place,
                "Anyone can sign up with an address they don't own, such as a customer's or "
                "one at your own company's domain, and is logged in at once.",
                f"Turn on Confirm email {SETTINGS}, Email.",
            )
        )
    length = auth.get("password_min_length")
    if isinstance(length, int) and length < MIN_PASSWORD:
        out.append(
            finding(
                f"cloud.supabase.weak_passwords.{ref}",
                Severity.info,
                f"{project}: passwords can be {length} characters short",
                place,
                "Short passwords are the first ones a guessing attack tries.",
                f"Set the minimum password length to {MIN_PASSWORD} or more {SETTINGS}, Email.",
                {"password_min_length": length},
            )
        )
    if auth.get("password_hibp_enabled") is False and LEAKED_ADVISOR not in advisors:
        out.append(
            finding(
                f"cloud.supabase.no_leaked_password_check.{ref}",
                Severity.info,
                f"{project}: passwords aren't checked against known leaks",
                place,
                "People can pick a password that's already in a leak, which is what password "
                "guessers try first. The check needs the Pro plan or higher.",
                f"On Pro or higher, turn on Prevent use of leaked passwords {SETTINGS}, Email.",
            )
        )
    if auth.get("security_captcha_enabled") is False:
        out.append(
            finding(
                f"cloud.supabase.no_captcha.{ref}",
                Severity.info,
                f"{project}: sign-up and login have no captcha",
                place,
                "Scripts can create accounts and try passwords as fast as the rate limits allow.",
                "Turn on captcha protection under Authentication, Attack Protection, with "
                "Turnstile or hCaptcha.",
            )
        )
    return out


def project(
    client: httpx.Client, skipped: Skipped, name: str, ref: Any, advisors: set[str]
) -> list[FindingIn]:
    auth = skipped.try_read(
        "Login settings",
        "Auth Config: Read",
        [
            f"cloud.supabase.email_unconfirmed.{ref}",
            f"cloud.supabase.weak_passwords.{ref}",
            f"cloud.supabase.no_leaked_password_check.{ref}",
            f"cloud.supabase.no_captcha.{ref}",
        ],
        partial(_auth_settings, client, ref),
    )
    return _auth_findings(name, ref, auth, advisors) if auth is not None else []


def members(client: httpx.Client, skipped: Skipped, organizations: set[str]) -> list[FindingIn]:
    out: list[FindingIn] = []
    for org in sorted(organizations):
        listed = skipped.try_read(
            "Members without MFA",
            "Organization Members: Read",
            [f"cloud.supabase.member_no_mfa.{org}"],
            partial(get_json, client, f"organizations/{org}/members"),
        )
        without = [str(m.get("user_id")) for m in listed or [] if m.get("mfa_enabled") is False]
        out += no_second_factor(
            check_id=f"cloud.supabase.member_no_mfa.{org}",
            place=f"supabase:organization {org}",
            member_ids=without,
            factor="multi-factor authentication",
            fix="Ask them to add an authenticator app under Account, Security. On Pro or "
            "higher you can then require it for the whole organization.",
        )
    return out
