"""Netlify: the sites in the account, their own domains, and whether each one sends plain HTTP on
to HTTPS. Netlify has no read-only tokens, so the token can write, but this module only ever sends
GET requests to the sites list. That list may carry a site's build settings; they are never read
or kept, and environment variables are never asked for.

Uses: worker.jobs.cloud (base, found, watch). Used by: worker.jobs.cloud.
"""

from typing import Any

import httpx

from core.findings import FindingIn, Severity
from worker.jobs.cloud import found
from worker.jobs.cloud.base import api_client, finding, get_json
from worker.jobs.cloud.watch import Watch, switch

BASE = "https://api.netlify.com/api/v1/"
PER_PAGE = 100
MAX_PAGES = 10


def _sites(client: httpx.Client) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for page in range(1, MAX_PAGES + 1):
        batch = get_json(client, "sites", {"page": page, "per_page": PER_PAGE})
        out += [s for s in batch or [] if isinstance(s, dict)]
        if len(batch or []) < PER_PAGE:
            break
    return out


def _domains(site: dict[str, Any]) -> list[str]:
    """The site's own domains: its main one, then its aliases."""
    names = [site.get("custom_domain"), *(site.get("domain_aliases") or [])]
    return [str(n) for n in names if n]


def _findings(site: dict[str, Any]) -> list[FindingIn]:
    name = str(site.get("name"))
    if not _domains(site) or site.get("force_ssl") is not False:
        return []
    return [
        finding(
            f"cloud.netlify.no_force_https.{name}",
            Severity.info,
            f"{name} doesn't force HTTPS",
            f"netlify:{name}",
            "Visitors arriving over plain HTTP on the site's own domain stay on it.",
            "In Netlify, open the site's Domain management, HTTPS, and turn on Force HTTPS.",
            {"domain": _domains(site)[0]},
        )
    ]


def _addresses(site: dict[str, Any]) -> list[found.Entry | None]:
    """The addresses that could be apps: the site's own domains, or its Netlify address when it
    has none."""
    own = _domains(site) or [str(site.get("ssl_url") or site.get("url") or "")]
    return [found.app(site.get("name"), address) for address in own]


def check(token: str) -> tuple[list[FindingIn], dict[str, Any]]:
    watch = Watch()
    with api_client(BASE, token) as client:
        sites = _sites(client)
    for site in sites:
        if _domains(site) and isinstance(site.get("force_ssl"), bool):
            key, name = f"site.{site.get('id')}.force_https", site.get("name")
            watch.note(key, f"{name}: Force HTTPS", switch(site["force_ssl"]), notable=True)
    data = {
        "sites": [
            {"name": str(s.get("name")), "domains": _domains(s), "force_https": s.get("force_ssl")}
            for s in sites
        ],
        "skipped": [],
        "watch": watch.as_data(),
        "found": found.listed(entry for s in sites for entry in _addresses(s)),
    }
    return [f for s in sites for f in _findings(s)], data
