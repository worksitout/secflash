"""Cloudflare, who can get into an account: members without two-factor login, and API tokens that
are old or unused. Keeps ids, dates and counts only: never a member's name or email address, and
never a token's name. Each part needs its own permission: without it that part says so and the
rest runs.

Uses: worker.jobs.cloud (base, backups, cloudflare_api, people).
Used by: worker.jobs.cloud.cloudflare.
"""

from functools import partial
from typing import Any

import httpx

from core.findings import FindingIn, Severity
from worker.jobs.cloud.backups import days_since, newest
from worker.jobs.cloud.base import Skipped, finding
from worker.jobs.cloud.cloudflare_api import all_pages
from worker.jobs.cloud.people import MAX_IDS, no_second_factor

UNUSED_DAYS = 90
OLD_DAYS = 365


def _without_2fa(members: list[dict[str, Any]]) -> list[str]:
    """Ids of accepted members whose user has two-factor off. An invite not yet accepted has no
    user to ask about."""
    return [
        str(m.get("id"))
        for m in members
        if m.get("status") == "accepted"
        and (m.get("user") or {}).get("two_factor_authentication_enabled") is False
    ]


def _age(stamp: Any) -> int | None:
    when = newest([stamp]) if stamp else None
    return days_since(when) if when else None


def _stale(tokens: list[dict[str, Any]]) -> tuple[list[str], list[str]]:
    """Ids of active tokens nobody has used for a while, and of ones that are old and never
    expire."""
    unused: list[str] = []
    old: list[str] = []
    for token in tokens:
        if token.get("status") != "active":
            continue
        issued = _age(token.get("issued_on"))
        idle = _age(token.get("last_used_on"))
        if (idle if idle is not None else issued or 0) > UNUSED_DAYS:
            unused.append(str(token.get("id")))
        elif not token.get("expires_on") and (issued or 0) > OLD_DAYS:
            old.append(str(token.get("id")))
    return unused, old


def _token_findings(account: str, tokens: list[dict[str, Any]]) -> list[FindingIn]:
    unused, old = _stale(tokens)
    if not unused and not old:
        return []
    n = len(unused) + len(old)
    return [
        finding(
            f"cloud.cloudflare.stale_tokens.{account}",
            Severity.info,
            f"{n} API token{'s are' if n != 1 else ' is'} old or unused",
            f"cloudflare:account {account}",
            f"{len(unused)} not used in {UNUSED_DAYS} days, {len(old)} over a year old with no "
            "end date. A token nobody uses still works for whoever finds it.",
            "Under Manage Account, Account API Tokens, delete the ones nothing uses, and roll "
            "the old ones with an end date.",
            {"unused": len(unused), "old": len(old), "token_ids": sorted(unused + old)[:MAX_IDS]},
        )
    ]


def check(client: httpx.Client, skipped: Skipped, accounts: list[str]) -> list[FindingIn]:
    out: list[FindingIn] = []
    for account in accounts:
        members = skipped.try_read(
            "Members without 2FA",
            "Account Settings: Read",
            [f"cloud.cloudflare.member_no_2fa.{account}"],
            partial(all_pages, client, f"accounts/{account}/members"),
        )
        out += no_second_factor(
            check_id=f"cloud.cloudflare.member_no_2fa.{account}",
            place=f"cloudflare:account {account}",
            member_ids=_without_2fa(members or []),
            factor="two-factor authentication",
            fix="Ask them to turn it on under My Profile, Authentication, then require it "
            "for everyone under Manage Account, Members.",
        )
        tokens = skipped.try_read(
            "API tokens",
            "Account API Tokens: Read",
            [f"cloud.cloudflare.stale_tokens.{account}"],
            partial(all_pages, client, f"accounts/{account}/tokens"),
        )
        out += _token_findings(account, tokens or [])
    return out
