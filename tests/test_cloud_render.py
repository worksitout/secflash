"""Tests for the Render integration through a fake API shaped from Render's published API
description: a Postgres database and a Key Value instance open to every address, an empty or
narrow access list, the addresses listed for Find your apps, paging by cursor, a refused key, a
key that can't read one part, and that only GET is ever sent.

Uses: worker.jobs.cloud.render, respx. Used by: pytest.
"""

from typing import Any

import httpx
import pytest
import respx

from core.findings import Severity
from worker.jobs.cloud import render
from worker.jobs.cloud.base import CloudError

API = "https://api.render.com/v1"
TOKEN = "secret-token-value"
OPEN = [{"cidrBlock": "0.0.0.0/0", "description": "everywhere"}]
OFFICE = [{"cidrBlock": "203.0.113.7/32", "description": "office"}]


def _service(name: str, kind: str = "web_service") -> dict[str, Any]:
    details = {"url": f"https://{name}.onrender.com"} if kind in render.PUBLIC else {}
    return {"id": f"srv-{name}", "name": name, "type": kind, "serviceDetails": details}


def _wrapped(key: str, items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [{key: item, "cursor": f"c-{n}"} for n, item in enumerate(items)]


def _api(
    services: list[dict[str, Any]] | None = None,
    postgres: list[dict[str, Any]] | None = None,
    key_value: list[dict[str, Any]] | None = None,
    domains: dict[str, list[dict[str, Any]]] | None = None,
) -> None:
    services = services or []
    respx.get(f"{API}/services").mock(
        return_value=httpx.Response(200, json=_wrapped("service", services))
    )
    for service in services:
        own = (domains or {}).get(service["name"], [])
        respx.get(f"{API}/services/{service['id']}/custom-domains").mock(
            return_value=httpx.Response(200, json=_wrapped("customDomain", own))
        )
    respx.get(f"{API}/postgres").mock(
        return_value=httpx.Response(200, json=_wrapped("postgres", postgres or []))
    )
    respx.get(f"{API}/key-value").mock(
        return_value=httpx.Response(200, json=_wrapped("keyValue", key_value or []))
    )


@respx.mock
def test_render_flags_a_postgres_open_to_every_address() -> None:
    _api(postgres=[{"id": "dpg-1", "name": "main", "ipAllowList": OPEN}])
    findings, data = render.check(TOKEN)
    assert [f.check_id for f in findings] == ["cloud.render.postgres_open.dpg-1"]
    assert findings[0].severity is Severity.medium
    assert findings[0].location == "render:main"
    assert data["stores"] == [{"name": "main", "kind": "Postgres database", "open": True}]


@respx.mock
def test_render_flags_a_key_value_instance_open_to_every_address() -> None:
    _api(key_value=[{"id": "red-1", "name": "cache", "ipAllowList": OPEN}])
    findings, _ = render.check(TOKEN)
    assert [f.check_id for f in findings] == ["cloud.render.keyvalue_open.red-1"]
    assert findings[0].severity is Severity.medium


@respx.mock
def test_render_is_quiet_on_an_empty_or_narrow_access_list() -> None:
    _api(
        postgres=[{"id": "dpg-1", "name": "main", "ipAllowList": OFFICE}],
        key_value=[{"id": "red-1", "name": "cache", "ipAllowList": []}],
    )
    findings, data = render.check(TOKEN)
    assert findings == []
    assert [s["open"] for s in data["stores"]] == [False, False]


@respx.mock
def test_render_lists_verified_own_domains_or_the_render_address_as_found() -> None:
    _api(
        services=[_service("shop"), _service("docs", "static_site"), _service("jobs", "cron_job")],
        domains={
            "shop": [
                {"name": "shop.example", "verificationStatus": "verified"},
                {"name": "new.example", "verificationStatus": "unverified"},
            ]
        },
    )
    _, data = render.check(TOKEN)
    assert data["found"] == [
        {"kind": "app", "name": "docs", "address": "https://docs.onrender.com"},
        {"kind": "app", "name": "shop", "address": "https://shop.example"},
    ]
    assert {"name": "jobs", "type": "cron_job"} in data["services"]


@respx.mock
def test_render_reads_every_page_by_cursor() -> None:
    full = _wrapped("postgres", [{"id": f"d{n}", "name": f"d{n}"} for n in range(render.LIMIT)])
    _api()
    route = respx.get(f"{API}/postgres").mock(
        side_effect=[
            httpx.Response(200, json=full),
            httpx.Response(200, json=_wrapped("postgres", [{"id": "last", "name": "last"}])),
        ]
    )
    _, data = render.check(TOKEN)
    assert len(data["stores"]) == render.LIMIT + 1
    assert route.calls[1].request.url.params["cursor"] == f"c-{render.LIMIT - 1}"


@respx.mock
def test_render_says_when_the_key_is_refused_and_only_reads() -> None:
    respx.get(f"{API}/services").mock(return_value=httpx.Response(401, json={}))
    with pytest.raises(CloudError, match="token"):
        render.check(TOKEN)
    assert {call.request.method for call in respx.calls} == {"GET"}


@respx.mock
def test_a_part_the_key_cant_read_is_listed_and_the_rest_still_runs() -> None:
    _api(key_value=[{"id": "red-1", "name": "cache", "ipAllowList": OPEN}])
    respx.get(f"{API}/postgres").mock(return_value=httpx.Response(403, json={}))
    findings, data = render.check(TOKEN)
    assert [f.check_id for f in findings] == ["cloud.render.keyvalue_open.red-1"]
    assert data["skipped"] == [
        {
            "check": "Postgres databases",
            "needs": "an API key that can read Postgres databases",
            "ids": ["cloud.render.postgres_open."],
        }
    ]
    assert {call.request.method for call in respx.calls} == {"GET"}
    assert TOKEN not in str(data)


@respx.mock
def test_one_services_page_or_one_products_list_gone_doesnt_fail_the_check() -> None:
    _api(
        services=[_service("gone"), _service("shop")],
        postgres=[{"id": "pg-1", "name": "db", "ipAllowList": OPEN}],
    )
    missing = httpx.Response(404, json={})
    respx.get(f"{API}/services/srv-gone/custom-domains").mock(return_value=missing)
    respx.get(f"{API}/key-value").mock(return_value=missing)
    findings, data = render.check(TOKEN)
    assert [f.check_id for f in findings] == ["cloud.render.postgres_open.pg-1"]
    assert data["found"] == [
        {"kind": "app", "name": "shop", "address": "https://shop.onrender.com"}
    ]
    # Not read, with no permission named; Key Value findings are kept as they were.
    assert data["skipped"] == [
        {"check": "Custom domains", "needs": "", "ids": []},
        {"check": "Key Value instances", "needs": "", "ids": ["cloud.render.keyvalue_open."]},
    ]


@respx.mock
def test_the_services_list_missing_still_fails_the_check() -> None:
    respx.get(f"{API}/services").mock(return_value=httpx.Response(404, json={}))
    with pytest.raises(CloudError, match="HTTP 404"):
        render.check(TOKEN)
