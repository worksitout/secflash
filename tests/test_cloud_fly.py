"""Tests for the Fly.io integration through a fake Machines API shaped from Fly's published API
description: an app that answers plain HTTP without a redirect, one that forces HTTPS, hostnames
and addresses, the organization read from the token, a refused token, a token that can't read
one part, and that only GET is ever sent and no Machine environment is kept.

Uses: worker.jobs.cloud.fly, respx. Used by: pytest.
"""

from typing import Any

import httpx
import pytest
import respx

from core.findings import Severity
from worker.jobs.cloud import fly
from worker.jobs.cloud.base import CloudError

API = "https://api.machines.dev/v1"
TOKEN = "FlyV1 fm2_secret-token-value"
TLS = {"port": 443, "handlers": ["tls", "http"]}


def _machine(*ports: dict[str, Any]) -> dict[str, Any]:
    service = {"protocol": "tcp", "internal_port": 8080, "ports": list(ports)}
    return {
        "id": "m1",
        "config": {"env": {"DATABASE_URL": "machine-secret"}, "services": [service]},
    }


def _api(
    apps: dict[str, list[dict[str, Any]]],
    hostnames: dict[str, list[str]] | None = None,
    ips: dict[str, list[dict[str, Any]]] | None = None,
    org: str = "acme",
) -> None:
    respx.get(f"{API}/tokens/current").mock(
        return_value=httpx.Response(200, json={"tokens": [{"org_slug": org}]})
    )
    listed = [{"id": f"id-{n}", "name": n, "machine_count": len(m)} for n, m in apps.items()]
    respx.get(f"{API}/apps", params={"org_slug": org}).mock(
        return_value=httpx.Response(200, json={"apps": listed, "total_apps": len(listed)})
    )
    for name, machines in apps.items():
        respx.get(f"{API}/apps/{name}/machines").mock(
            return_value=httpx.Response(200, json=machines)
        )
        certificates = [{"hostname": h} for h in (hostnames or {}).get(name, [])]
        respx.get(f"{API}/apps/{name}/certificates").mock(
            return_value=httpx.Response(200, json={"certificates": certificates})
        )
        respx.get(f"{API}/apps/{name}/ip_assignments").mock(
            return_value=httpx.Response(200, json={"ips": (ips or {}).get(name, [])})
        )


@respx.mock
def test_fly_flags_an_app_that_answers_plain_http_without_a_redirect() -> None:
    _api({"shop": [_machine({"port": 80, "handlers": ["http"]}, TLS)]})
    findings, _ = fly.check(TOKEN)
    assert [f.check_id for f in findings] == ["cloud.fly.http_not_forced.shop"]
    assert findings[0].severity is Severity.info
    assert findings[0].evidence == {"ports": [80]}


@respx.mock
def test_fly_is_quiet_when_http_is_forced_to_https_or_isnt_served() -> None:
    _api(
        {
            "forced": [_machine({"port": 80, "handlers": ["http"], "force_https": True}, TLS)],
            "tls-only": [_machine(TLS)],
            "raw-tcp": [_machine({"port": 5432, "handlers": []})],
            "empty": [],
        }
    )
    findings, _ = fly.check(TOKEN)
    assert findings == []


@respx.mock
def test_fly_lists_hostnames_or_the_fly_dev_address_as_found_and_ips_as_data() -> None:
    _api(
        {"shop": [_machine(TLS)], "docs": [_machine(TLS)], "worker": []},
        hostnames={"shop": ["shop.example", "*.shop.example"]},
        ips={
            "shop": [
                {"ip": "203.0.113.9", "shared": False},
                {"ip": "198.51.100.1", "shared": True},
                {"ip": "203.0.113.200", "egress": True},
            ]
        },
    )
    _, data = fly.check(TOKEN)
    assert data["found"] == [
        {"kind": "app", "name": "docs", "address": "https://docs.fly.dev"},
        {"kind": "app", "name": "shop", "address": "https://shop.example"},
    ]
    shop = data["apps"][0]
    assert shop["dedicated_ips"] == ["203.0.113.9"] and shop["shared_ips"] == ["198.51.100.1"]


@respx.mock
def test_fly_falls_back_to_the_personal_organization() -> None:
    _api({}, org="personal")
    respx.get(f"{API}/tokens/current").mock(return_value=httpx.Response(401, json={}))
    _, data = fly.check(TOKEN)
    assert data["apps"] == []


@respx.mock
def test_fly_says_when_the_token_is_refused_and_only_reads() -> None:
    respx.get(f"{API}/tokens/current").mock(return_value=httpx.Response(401, json={}))
    respx.get(f"{API}/apps").mock(return_value=httpx.Response(401, json={}))
    with pytest.raises(CloudError, match="token"):
        fly.check(TOKEN)
    assert {call.request.method for call in respx.calls} == {"GET"}


@respx.mock
def test_a_part_the_token_cant_read_is_listed_and_the_rest_still_runs() -> None:
    _api({"shop": [_machine({"port": 80, "handlers": ["http"]})]})
    respx.get(f"{API}/apps/shop/certificates").mock(return_value=httpx.Response(403, json={}))
    findings, data = fly.check(TOKEN)
    assert [f.check_id for f in findings] == ["cloud.fly.http_not_forced.shop"]
    assert [part["check"] for part in data["skipped"]] == ["Hostnames"]
    assert "readonly" in data["skipped"][0]["needs"]


@respx.mock
def test_fly_sends_the_token_as_documented_and_keeps_no_secret() -> None:
    _api({"shop": [_machine({"port": 80, "handlers": ["http"]})]})
    findings, data = fly.check(TOKEN)
    assert {call.request.method for call in respx.calls} == {"GET"}
    assert respx.calls[0].request.headers["authorization"] == f"Bearer {TOKEN}"
    kept = str(data) + str([f.model_dump() for f in findings])
    assert "machine-secret" not in kept and TOKEN not in kept


@respx.mock
def test_one_apps_pages_gone_lists_the_parts_and_the_other_apps_are_still_read() -> None:
    plain = _machine({"port": 80, "handlers": ["http"]})
    _api({"gone": [plain], "shop": [plain]}, hostnames={"shop": ["shop.example"]})
    for page in ("machines", "certificates", "ip_assignments"):
        respx.get(f"{API}/apps/gone/{page}").mock(return_value=httpx.Response(404, json={}))
    findings, data = fly.check(TOKEN)
    assert [f.check_id for f in findings] == ["cloud.fly.http_not_forced.shop"]
    assert [app["name"] for app in data["apps"]] == ["gone", "shop"]
    assert data["apps"][1]["hostnames"] == ["shop.example"]
    # Not read, with no permission named; the gone app's finding is kept as it was.
    assert data["skipped"] == [
        {"check": "Machines", "needs": "", "ids": ["cloud.fly.http_not_forced.gone"]},
        {"check": "Hostnames", "needs": "", "ids": []},
        {"check": "Addresses", "needs": "", "ids": []},
    ]


@respx.mock
def test_the_apps_list_missing_still_fails_the_check() -> None:
    _api({"shop": []})
    respx.get(f"{API}/apps", params={"org_slug": "acme"}).mock(
        return_value=httpx.Response(404, json={})
    )
    with pytest.raises(CloudError, match="HTTP 404"):
        fly.check(TOKEN)
