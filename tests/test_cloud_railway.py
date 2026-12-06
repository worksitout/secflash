"""Tests for the Railway integration through a fake GraphQL API shaped from Railway's public
schema: a database port published through a TCP proxy, a proxy to another port, the domains
listed for Find your apps, a refused token (HTTP 200 with "Not Authorized", as Railway answers),
a part that can't be read, and that every request is a read query, never a mutation.

Uses: worker.jobs.cloud.railway, respx. Used by: pytest.
"""

import json
from typing import Any

import httpx
import pytest
import respx

from core.findings import Severity
from worker.jobs.cloud import railway
from worker.jobs.cloud.base import CloudError

API = "https://backboard.railway.com/graphql/v2"
TOKEN = "secret-token-value"
DENIED = {"errors": [{"message": "Not Authorized", "path": ["projects"]}], "data": None}


def _edges(nodes: list[dict[str, Any]]) -> dict[str, Any]:
    return {"edges": [{"node": node} for node in nodes]}


def _instance(name: str, own: list[str] | None = None, railway_domain: str = "") -> dict[str, Any]:
    return {
        "serviceId": f"svc-{name}",
        "serviceName": name,
        "domains": {
            "customDomains": [{"domain": d} for d in own or []],
            "serviceDomains": [{"domain": railway_domain}] if railway_domain else [],
        },
    }


def _api(
    instances: list[dict[str, Any]],
    proxies: dict[str, list[dict[str, Any]]] | None = None,
    proxies_answer: httpx.Response | None = None,
) -> respx.Route:
    """One project, "shop", with one environment holding `instances`; `proxies` by service
    name."""

    def answer(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        query, variables = body["query"], body["variables"]
        if "projects(" in query:
            page = {**_edges([{"id": "p1", "name": "shop"}]), "pageInfo": {"hasNextPage": False}}
            return httpx.Response(200, json={"data": {"projects": page}})
        if "project(" in query:
            env = {"id": "env-1", "name": "production", "serviceInstances": _edges(instances)}
            return httpx.Response(200, json={"data": {"project": {"environments": _edges([env])}}})
        if proxies_answer is not None:
            return proxies_answer
        data = {}
        for n in range(len(variables) // 2):
            assert variables[f"e{n}"] == "env-1"
            name = variables[f"s{n}"].removeprefix("svc-")
            data[f"p{n}"] = (proxies or {}).get(name, [])
        return httpx.Response(200, json={"data": data})

    return respx.post(API).mock(side_effect=answer)


def _proxy(port: int) -> dict[str, Any]:
    return {"domain": "roundhouse.proxy.rlwy.net", "proxyPort": 41234, "applicationPort": port}


@respx.mock
def test_railway_flags_a_database_port_published_through_a_tcp_proxy() -> None:
    _api([_instance("Postgres")], {"Postgres": [_proxy(5432)]})
    findings, _ = railway.check(TOKEN)
    assert [f.check_id for f in findings] == ["cloud.railway.public_database.svc-Postgres"]
    assert findings[0].severity is Severity.medium
    assert findings[0].location == "railway:shop/Postgres"
    assert "PostgreSQL" in findings[0].title
    assert findings[0].evidence == {
        "address": "roundhouse.proxy.rlwy.net:41234",
        "port": 5432,
        "environment": "production",
    }


@respx.mock
def test_railway_is_quiet_without_a_proxy_or_with_one_to_another_port() -> None:
    _api([_instance("Postgres"), _instance("game")], {"game": [_proxy(25565)]})
    findings, data = railway.check(TOKEN)
    assert findings == []
    assert data["skipped"] == []


@respx.mock
def test_railway_lists_own_domains_or_the_railway_address_as_found() -> None:
    _api(
        [
            _instance("web", ["shop.example"], "web-production.up.railway.app"),
            _instance("api", railway_domain="api-production.up.railway.app"),
            _instance("Postgres"),
        ]
    )
    _, data = railway.check(TOKEN)
    assert data["found"] == [
        {"kind": "app", "name": "api", "address": "https://api-production.up.railway.app"},
        {"kind": "app", "name": "web", "address": "https://shop.example"},
    ]
    assert data["projects"] == ["shop"]


@respx.mock
def test_railway_says_when_the_token_is_refused() -> None:
    respx.post(API).mock(return_value=httpx.Response(200, json=DENIED))
    with pytest.raises(CloudError, match="token"):
        railway.check(TOKEN)


@respx.mock
def test_a_part_that_cant_be_read_is_listed_and_the_rest_still_runs() -> None:
    _api(
        [_instance("web", ["shop.example"]), _instance("Postgres")],
        proxies_answer=httpx.Response(200, json=DENIED),
    )
    findings, data = railway.check(TOKEN)
    assert findings == []
    assert data["found"] == [{"kind": "app", "name": "web", "address": "https://shop.example"}]
    assert data["skipped"] == [
        {
            "check": "Database exposure",
            "needs": "a token that can read the services' networking",
            "ids": ["cloud.railway.public_database."],
        }
    ]


@respx.mock
def test_railway_only_sends_read_queries_and_keeps_no_token() -> None:
    route = _api([_instance("Postgres")], {"Postgres": [_proxy(5432)]})
    findings, data = railway.check(TOKEN)
    for call in route.calls:
        query = json.loads(call.request.content)["query"]
        assert query.startswith("query") and "mutation" not in query.lower()
        assert call.request.headers["authorization"] == f"Bearer {TOKEN}"
    assert TOKEN not in str(data) + str([f.model_dump() for f in findings])


@respx.mock
def test_railway_asks_about_many_services_in_batches() -> None:
    names = [f"s{n}" for n in range(railway.BATCH + 1)]
    route = _api([_instance(name) for name in names])
    railway.check(TOKEN)
    assert len(route.calls) == 4  # projects, the project, two batches of proxies
