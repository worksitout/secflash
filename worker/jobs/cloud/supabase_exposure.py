"""Supabase: what a project leaves open. Reads three settings per project and keeps named fields
only: storage buckets marked public, the addresses the database accepts connections from, and
whether it insists on SSL. The last two endpoints are marked experimental by Supabase. Each needs
its own permission: without it that part says so and the rest runs.

Uses: worker.jobs.cloud.base. Used by: worker.jobs.cloud.supabase.
"""

from functools import partial
from typing import Any

import httpx

from core.findings import FindingIn, Severity
from worker.jobs.cloud.base import Skipped, finding, get_json
from worker.jobs.cloud.watch import Watch, lines, switch

ANYWHERE = {"0.0.0.0/0", "::/0"}


def _buckets(project: str, ref: Any, buckets: list[dict[str, Any]]) -> list[FindingIn]:
    return [
        finding(
            f"cloud.supabase.public_bucket.{ref}.{b.get('name')}",
            Severity.medium,
            f"{project}: storage bucket {b.get('name')} is public",
            f"supabase:{project}",
            "Anyone with a file's address can download it, with no login and no policy "
            "checked. That's right for avatars and site images, and wrong for invoices, "
            "exports or anything your users upload in private.",
            "If the files aren't meant for everyone, make the bucket private under Storage "
            "and serve them with signed URLs.",
        )
        for b in buckets
        if b.get("public") is True
    ]


def allowed_addresses(state: dict[str, Any]) -> list[str] | None:
    """The addresses the database accepts, or None when the answer doesn't say."""
    config = state.get("config")
    if not isinstance(config, dict):
        return None
    return sorted({*(config.get("dbAllowedCidrs") or []), *(config.get("dbAllowedCidrsV6") or [])})


def _network(project: str, ref: Any, state: dict[str, Any]) -> list[FindingIn]:
    """Open to every address is a fault. An empty list isn't proven to mean the same, so it is
    only a note."""
    allowed = allowed_addresses(state)
    if allowed is None or (allowed and not ANYWHERE & set(allowed)):
        return []
    fix = (
        "Under Database, Settings, Network Restrictions, allow only the addresses your servers "
        "connect from. Apps that only use the Supabase API aren't affected."
    )
    if not allowed:
        return [
            finding(
                f"cloud.supabase.db_open.{ref}",
                Severity.info,
                f"{project}: the database has no network restrictions listed",
                f"supabase:{project}",
                "Supabase lists no allowed addresses for direct database connections. That "
                "may mean any address can try to connect with the database password.",
                fix,
            )
        ]
    return [
        finding(
            f"cloud.supabase.db_open.{ref}",
            Severity.medium,
            f"{project}: the database accepts connections from any address",
            f"supabase:{project}",
            "Postgres and the connection pooler answer the whole internet, so a leaked or "
            "guessed database password is enough to get in from anywhere.",
            fix,
        )
    ]


def ssl_enforced(state: dict[str, Any]) -> bool | None:
    value = (state.get("currentConfig") or {}).get("database")
    return value if isinstance(value, bool) else None


def _ssl(project: str, ref: Any, state: dict[str, Any]) -> list[FindingIn]:
    if ssl_enforced(state) is not False:
        return []
    return [
        finding(
            f"cloud.supabase.ssl_not_enforced.{ref}",
            Severity.medium,
            f"{project}: the database accepts connections without SSL",
            f"supabase:{project}",
            "A client that connects without SSL sends the database password and every row "
            "it reads in the clear.",
            "Turn on Enforce SSL on incoming connections under Database, Settings.",
        )
    ]


def check(
    client: httpx.Client, skipped: Skipped, watch: Watch, project: str, ref: Any
) -> list[FindingIn]:
    """The findings of one project. Also notes its network and SSL settings on `watch`, to compare
    with the next check."""
    buckets = skipped.try_read(
        "Storage buckets",
        "Storage: Read",
        [f"cloud.supabase.public_bucket.{ref}."],
        partial(get_json, client, f"projects/{ref}/storage/buckets"),
    )
    network = skipped.try_read(
        "Database network restrictions",
        "Network Restrictions: Read",
        [f"cloud.supabase.db_open.{ref}"],
        partial(get_json, client, f"projects/{ref}/network-restrictions"),
    )
    ssl = skipped.try_read(
        "Database SSL enforcement",
        "SSL Enforcement: Read",
        [f"cloud.supabase.ssl_not_enforced.{ref}"],
        partial(get_json, client, f"projects/{ref}/ssl-enforcement"),
    )
    out = _buckets(project, ref, buckets) if isinstance(buckets, list) else []
    out += _network(project, ref, network) if isinstance(network, dict) else []
    out += _ssl(project, ref, ssl) if isinstance(ssl, dict) else []
    allowed = allowed_addresses(network) if isinstance(network, dict) else None
    if allowed is not None:
        title = f"{project}: addresses the database accepts"
        watch.note(f"project.{ref}.network", title, lines(allowed), notable=True)
    enforced = ssl_enforced(ssl) if isinstance(ssl, dict) else None
    if enforced is not None:
        title = f"{project}: database SSL enforcement"
        watch.note(f"project.{ref}.ssl", title, switch(enforced), notable=True)
    return out
