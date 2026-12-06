"""Cloudflare, the parts that belong to an account, not a zone: which accounts the token reaches,
R2 buckets anyone can read, and the Pages projects that could be apps in SecFlash. Buckets and
Pages each need their own permission: without it that part says so and the rest runs. An account
is named by its id only, because its name is often the owner's email address.

Uses: worker.jobs.cloud (base, cloudflare_api, found). Used by: worker.jobs.cloud.cloudflare.
"""

from contextlib import suppress
from functools import partial
from typing import Any

import httpx

from core.findings import FindingIn, Severity
from worker.jobs.cloud import found
from worker.jobs.cloud.base import CloudError, Skipped, finding, or_none
from worker.jobs.cloud.cloudflare_api import all_pages, result

MAX_BUCKETS = 100


def account_ids(client: httpx.Client, zones: list[dict[str, Any]]) -> list[str]:
    """The accounts the token reaches: those its zones belong to, and those it lists. A token
    limited to zones may not list accounts, which is fine."""
    ids = {str((z.get("account") or {}).get("id") or "") for z in zones}
    with suppress(CloudError):
        ids |= {str(a.get("id") or "") for a in result(client, "accounts") or []}
    return sorted(ids - {""})


def _public_buckets(client: httpx.Client, account: str) -> list[dict[str, Any]]:
    """Each bucket's name, whether its r2.dev address is on, and how many of its own domains are.
    An account that never turned R2 on has no buckets."""
    base = f"accounts/{account}/r2/buckets"
    listed = or_none(partial(result, client, base, {"per_page": MAX_BUCKETS})) or {}
    out: list[dict[str, Any]] = []
    for bucket in listed.get("buckets") or []:
        name = str(bucket.get("name"))
        managed = or_none(partial(result, client, f"{base}/{name}/domains/managed")) or {}
        custom = or_none(partial(result, client, f"{base}/{name}/domains/custom")) or {}
        domains = [d for d in custom.get("domains") or [] if d.get("enabled")]
        out.append({"name": name, "r2_dev": bool(managed.get("enabled")), "domains": len(domains)})
    return out


def _bucket_findings(buckets: list[dict[str, Any]]) -> list[FindingIn]:
    out: list[FindingIn] = []
    for bucket in buckets:
        name, open_dev = bucket["name"], bucket["r2_dev"]
        if not open_dev and not bucket["domains"]:
            continue
        how = "its r2.dev address" if open_dev else "a domain of yours"
        out.append(
            finding(
                f"cloud.cloudflare.r2_public.{name}",
                Severity.medium if open_dev else Severity.info,
                f"R2 bucket {name} is public",
                f"cloudflare:{name}",
                f"Anyone who knows or guesses a file's name can download it through {how}. "
                "That's right for images and downloads, and wrong for backups, exports or "
                "uploads from your users."
                + (" Cloudflare means r2.dev for testing only." if open_dev else ""),
                "If the files aren't meant for everyone, turn off public access under R2, the "
                "bucket's Settings, and hand out signed links instead.",
                {"r2_dev": open_dev, "domains": bucket["domains"]},
            )
        )
    return out


def pages_sites(
    client: httpx.Client, skipped: Skipped, accounts: list[str]
) -> list[found.Entry | None]:
    """Pages projects as addresses that could be apps: a project's own domains, or its pages.dev
    address when it has none."""
    out: list[found.Entry | None] = []
    for account in accounts:
        path = f"accounts/{account}/pages/projects"
        projects = skipped.try_read(
            "Pages projects",
            "Cloudflare Pages: Read",
            [],
            partial(or_none, partial(all_pages, client, path)),
        )
        for project in projects or []:
            pages_dev = project.get("subdomain")
            own = [d for d in project.get("domains") or [] if d != pages_dev]
            out += [found.app(project.get("name"), d) for d in own or [pages_dev]]
    return out


def check(client: httpx.Client, skipped: Skipped, accounts: list[str]) -> list[FindingIn]:
    out: list[FindingIn] = []
    for account in accounts:
        buckets = skipped.try_read(
            "R2 buckets",
            "Workers R2 Storage: Read",
            ["cloud.cloudflare.r2_public."],
            partial(_public_buckets, client, account),
        )
        out += _bucket_findings(buckets or [])
    return out
