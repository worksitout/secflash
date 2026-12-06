"""Stripe: the webhook endpoints of the account, read with a restricted key (rk_live_ or rk_test_)
that has only Webhook Endpoints: Read (the permission webhook_read). Flags an endpoint that gets
every event, one on plain HTTP, and, with a test-mode key, a test-mode endpoint that sends to an
app address in SecFlash. Only GET is sent: SecFlash never writes to Stripe. A key sees only its
own mode, so a live key reads live endpoints and a test key test ones. Two-factor for the
account's members and Radar rules aren't in Stripe's API, so they are not read.

Webhook addresses can carry a token in their query string: only the scheme, host and path are
kept.

API (Bearer key, base https://api.stripe.com/v1): GET /webhook_endpoints
(https://docs.stripe.com/api/webhook_endpoints/list, object:
https://docs.stripe.com/api/webhook_endpoints/object). Permission:
https://docs.stripe.com/keys/permissions-reference (webhook_read). Restricted keys:
https://docs.stripe.com/keys/restricted-api-keys.

Uses: worker.jobs.cloud (base, found, watch). Used by: worker.jobs.cloud.
"""

from typing import Any
from urllib.parse import urlsplit

import httpx

from core.findings import FindingIn, Severity
from worker.jobs.cloud import found
from worker.jobs.cloud.base import api_client, finding, get_json
from worker.jobs.cloud.watch import Watch, lines

BASE = "https://api.stripe.com/v1/"
LIMIT = 100
MAX_PAGES = 10
TEST_PREFIX = "rk_test_"


def _endpoints(client: httpx.Client) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    query: dict[str, Any] = {"limit": LIMIT}
    for _ in range(MAX_PAGES):
        page = get_json(client, "webhook_endpoints", query) or {}
        batch = [e for e in page.get("data") or [] if isinstance(e, dict)]
        out += batch
        if not page.get("has_more") or not batch:
            break
        query = {**query, "starting_after": batch[-1].get("id")}
    return out


def shown_url(url: Any) -> str:
    """The address without its query, fragment or login part, which can hold a token."""
    parts = urlsplit(str(url or ""))
    host = (parts.hostname or "").lower()
    port = f":{parts.port}" if parts.port else ""
    return f"{parts.scheme.lower()}://{host}{port}{parts.path}" if host else ""


def _all_events(endpoint: dict[str, Any]) -> bool:
    return "*" in (endpoint.get("enabled_events") or [])


def _findings(endpoint: dict[str, Any], app_hosts: set[str]) -> list[FindingIn]:
    if endpoint.get("status") != "enabled":
        return []
    eid, url = endpoint.get("id"), shown_url(endpoint.get("url"))
    host = found.host_of(url)
    where = f"stripe:{url}"
    live = endpoint.get("livemode") is True
    evidence = {"url": url, "mode": "live" if live else "test"}
    out: list[FindingIn] = []
    if url.startswith("http://"):
        out.append(
            finding(
                f"cloud.stripe.plain_http.{eid}",
                Severity.medium,
                "Stripe webhook is sent over plain HTTP",
                where,
                "Payment events to this address travel unencrypted.",
                "In Stripe, Developers, Webhooks: point the endpoint at an https:// address.",
                evidence,
            )
        )
    if _all_events(endpoint):
        out.append(
            finding(
                f"cloud.stripe.all_events.{eid}",
                Severity.info,
                "Stripe webhook receives every event",
                where,
                "The endpoint listens to all events, not only the ones your app handles.",
                "In Stripe, Developers, Webhooks: edit the endpoint and pick only the events "
                "your app uses.",
                evidence,
            )
        )
    if not live and host and found.covered(host, app_hosts):
        out.append(
            finding(
                f"cloud.stripe.test_to_app.{eid}",
                Severity.info,
                "Stripe test-mode webhook sends to an app in SecFlash",
                where,
                f"Test events, such as fake payments, go to {host}, an address of an app "
                "SecFlash checks.",
                "In Stripe's test mode, point the endpoint at a staging address, or check that "
                "the app refuses events signed with the test secret.",
                evidence,
            )
        )
    return out


def check(token: str, app_hosts: set[str] | None = None) -> tuple[list[FindingIn], dict[str, Any]]:
    watch = Watch()
    with api_client(BASE, token) as client:
        endpoints = _endpoints(client)
    findings = [f for e in endpoints for f in _findings(e, app_hosts or set())]
    active = [e for e in endpoints if e.get("status") == "enabled"]
    watch.note(
        "webhooks",
        "Webhook endpoints",
        lines(
            f"{shown_url(e.get('url'))} ({'all events' if _all_events(e) else 'chosen events'})"
            for e in active
        ),
        notable=True,
    )
    data = {
        "mode": "test" if token.startswith(TEST_PREFIX) else "live",
        "endpoints": [
            {
                "url": shown_url(e.get("url")),
                "events": "all" if _all_events(e) else len(e.get("enabled_events") or []),
                "live": e.get("livemode") is True,
                "enabled": e.get("status") == "enabled",
            }
            for e in endpoints
        ],
        "skipped": [],
        "watch": watch.as_data(),
        "found": [],
    }
    return findings, data
