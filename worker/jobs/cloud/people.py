"""The account check the providers share: members who log in without a second factor. A member is
only ever an id and a count here. Member lists carry names and email addresses, and none of that
is read into a finding, stored or shown. The caller passes the check_id, so every provider keeps
its own id and code.

Uses: worker.jobs.cloud.base. Used by: worker.jobs.cloud (cloudflare_people, supabase_auth).
"""

from core.findings import FindingIn, Severity
from worker.jobs.cloud.base import finding

MAX_IDS = 50


def no_second_factor(
    check_id: str, place: str, member_ids: list[str], factor: str, fix: str
) -> list[FindingIn]:
    """One finding for the account, however many members it is about."""
    n = len(member_ids)
    if n == 0:
        return []
    who = "1 member logs in" if n == 1 else f"{n} members log in"
    return [
        finding(
            check_id,
            Severity.medium,
            f"{who} without {factor}",
            place,
            "One stolen or reused password is then enough to get into the account, and with "
            "it everything the account runs.",
            fix,
            {"count": n, "member_ids": sorted(member_ids)[:MAX_IDS]},
        )
    ]
