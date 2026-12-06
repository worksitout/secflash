"""Render: the web services and static sites in the account with their own domains, and each
Postgres database or Key Value instance whose access list lets every address connect. Render's
API keys can write, but this module only ever sends GET requests, and never reads environment
variables or connection details.

Uses: worker.jobs.cloud (base, found). Used by: worker.jobs.cloud.
"""

from functools import partial
from typing import Any
from urllib.parse import quote

import httpx

from core.findings import FindingIn, Severity
from worker.jobs.cloud import found
from worker.jobs.cloud.base import Skipped, api_client, finding, get_json

BASE = "https://api.render.com/v1/"
LIMIT = 100
MAX_PAGES = 10
MAX_SERVICES = 100  # each one costs a call for its own domains
PUBLIC = ("web_service", "static_site")
EVERYONE = ("0.0.0.0/0", "::/0")
POSTGRES = "Postgres database"
STORES = (
    # (path, the key each item sits under, what it's called, its check ids' prefix)
    ("postgres", "postgres", POSTGRES, "cloud.render.postgres_open."),
    ("key-value", "keyValue", "Key Value instance", "cloud.render.keyvalue_open."),
)


def _pages(client: httpx.Client, path: str, key: str, **params: Any) -> list[dict[str, Any]]:
    """Every item of a list. Render wraps each one with the cursor of its place in the list."""
    out: list[dict[str, Any]] = []
    query: dict[str, Any] = {**params, "limit": LIMIT}
    for _ in range(MAX_PAGES):
        batch = get_json(client, path, query) or []
        out += [item[key] for item in batch if isinstance(item.get(key), dict)]
        if len(batch) < LIMIT or not batch[-1].get("cursor"):
            break
        query = {**query, "cursor": batch[-1]["cursor"]}
    return out


def _open(store: dict[str, Any]) -> bool:
    """Whether the access list has a rule for every address. An empty list lets nobody in from
    outside Render, so it isn't open."""
    return any(rule.get("cidrBlock") in EVERYONE for rule in store.get("ipAllowList") or [])


def _open_to_all(label: str, store: dict[str, Any], check_id: str) -> FindingIn:
    name = str(store.get("name"))
    return finding(
        check_id,
        Severity.medium,
        f"{label} {name} accepts connections from any address",
        f"render:{name}",
        "Its access list has a rule for 0.0.0.0/0, so only the password stands between it and "
        "the internet.",
        "In Render, open it, then Networking (Access control), and replace 0.0.0.0/0 with your "
        "own addresses, or remove every rule if only your Render services use it.",
    )


def _store_findings(stores: list[dict[str, Any]], label: str) -> list[FindingIn]:
    out: list[FindingIn] = []
    for store in (s for s in stores if _open(s)):
        key = store.get("id")
        if label == POSTGRES:
            out.append(_open_to_all(label, store, check_id=f"cloud.render.postgres_open.{key}"))
        else:
            out.append(_open_to_all(label, store, check_id=f"cloud.render.keyvalue_open.{key}"))
    return out


def _addresses(client: httpx.Client, service: dict[str, Any]) -> list[found.Entry | None]:
    """The service's verified own domains, or its onrender.com address when it has none."""
    path = f"services/{quote(str(service.get('id')), safe='')}/custom-domains"
    domains = _pages(client, path, "customDomain")
    own = [d.get("name") for d in domains if d.get("verificationStatus") == "verified"]
    url = (service.get("serviceDetails") or {}).get("url")
    return [found.app(service.get("name"), address) for address in own or [url]]


def check(token: str) -> tuple[list[FindingIn], dict[str, Any]]:
    skipped = Skipped()
    findings: list[FindingIn] = []
    stores: list[dict[str, Any]] = []
    entries: list[found.Entry | None] = []
    with api_client(BASE, token) as client:
        services = _pages(client, "services", "service", includePreviews="false")
        public = [s for s in services if s.get("type") in PUBLIC][:MAX_SERVICES]
        for service in public:
            # One service's page can be gone (deleted since the list was read): the rest go on.
            read = skipped.read_item(
                "Custom domains",
                "an API key that can read custom domains",
                (),
                partial(_addresses, client, service),
            )
            entries += read if read is not None else []
        for path, key, label, prefix in STORES:
            # A product's list that isn't there is that part not read (its findings stay as
            # they were), not the end of the check: the services list above is the main one.
            listed = skipped.read_item(
                f"{label}s",
                f"an API key that can read {label}s",
                (prefix,),
                partial(_pages, client, path, key),
            )
            findings += _store_findings(listed or [], label)
            stores += [
                {"name": str(s.get("name")), "kind": label, "open": _open(s)} for s in listed or []
            ]
    data = {
        "services": [{"name": str(s.get("name")), "type": str(s.get("type"))} for s in services],
        "stores": stores,
        "skipped": skipped.as_data(),
        "found": found.listed(entries),
    }
    return findings, data
