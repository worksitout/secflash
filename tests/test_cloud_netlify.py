"""Tests for the Netlify integration through a fake API shaped from Netlify's published API
description: a site with its own domain that doesn't force HTTPS, the addresses listed for Find
your apps, paging, a refused token, and that only GET is ever sent and build settings are not kept.

Uses: worker.jobs.cloud.netlify, respx. Used by: pytest.
"""

from typing import Any

import httpx
import pytest
import respx

from core.findings import Severity
from worker.jobs.cloud import netlify
from worker.jobs.cloud.base import CloudError

API = "https://api.netlify.com/api/v1"
TOKEN = "secret-token-value"


def _site(name: str, **more: Any) -> dict[str, Any]:
    return {
        "id": f"id-{name}",
        "name": name,
        "url": f"http://{name}.netlify.app",
        "ssl_url": f"https://{name}.netlify.app",
        "custom_domain": None,
        "domain_aliases": [],
        "force_ssl": None,
        "build_settings": {"env": {"API_KEY": "build-secret"}},
        **more,
    }


def _api(sites: list[dict[str, Any]]) -> None:
    respx.get(f"{API}/sites").mock(return_value=httpx.Response(200, json=sites))


@respx.mock
def test_netlify_flags_an_own_domain_that_doesnt_force_https() -> None:
    _api([_site("shop", custom_domain="shop.example", force_ssl=False)])
    findings, data = netlify.check(TOKEN)
    assert [f.check_id for f in findings] == ["cloud.netlify.no_force_https.shop"]
    assert findings[0].severity is Severity.info
    assert findings[0].location == "netlify:shop"
    assert data["sites"] == [{"name": "shop", "domains": ["shop.example"], "force_https": False}]


@respx.mock
def test_netlify_is_quiet_when_https_is_forced_unknown_or_there_is_no_own_domain() -> None:
    _api(
        [
            _site("forced", custom_domain="a.example", force_ssl=True),
            _site("unknown", custom_domain="b.example"),
            _site("plain", force_ssl=False),
        ]
    )
    findings, _ = netlify.check(TOKEN)
    assert findings == []


@respx.mock
def test_netlify_lists_own_domains_or_the_netlify_address_as_found() -> None:
    _api(
        [
            _site("shop", custom_domain="shop.example", domain_aliases=["www.shop.example"]),
            _site("docs"),
        ]
    )
    _, data = netlify.check(TOKEN)
    assert data["found"] == [
        {"kind": "app", "name": "docs", "address": "https://docs.netlify.app"},
        {"kind": "app", "name": "shop", "address": "https://shop.example"},
        {"kind": "app", "name": "shop", "address": "https://www.shop.example"},
    ]


@respx.mock
def test_netlify_reads_every_page() -> None:
    full = [_site(f"s{n}") for n in range(netlify.PER_PAGE)]
    route = respx.get(f"{API}/sites").mock(
        side_effect=[httpx.Response(200, json=full), httpx.Response(200, json=[_site("last")])]
    )
    _, data = netlify.check(TOKEN)
    assert len(data["sites"]) == netlify.PER_PAGE + 1
    assert [call.request.url.params["page"] for call in route.calls] == ["1", "2"]


@respx.mock
def test_netlify_only_reads_and_keeps_no_build_settings_or_token() -> None:
    _api([_site("shop", custom_domain="shop.example", force_ssl=False)])
    findings, data = netlify.check(TOKEN)
    assert {call.request.method for call in respx.calls} == {"GET"}
    kept = str(data) + str([f.model_dump() for f in findings])
    assert "build-secret" not in kept and TOKEN not in kept


@respx.mock
def test_netlify_says_when_the_token_is_refused() -> None:
    respx.get(f"{API}/sites").mock(return_value=httpx.Response(401, json={}))
    with pytest.raises(CloudError, match="token"):
        netlify.check(TOKEN)
