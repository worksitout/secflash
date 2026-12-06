"""Tests for the Coolify integration through a fake API shaped from Coolify's API reference: a
public database, a database without a backup schedule, apps on plain HTTP, without forced HTTPS
and with build arguments, an instance behind the newest release, the apps and servers listed for
Find your apps, a token that can't read one part, a refused token, the address rules (https only,
no private addresses, Coolify Cloud when empty), and that only GET is sent and the token goes only
to the saved host.

Uses: worker.jobs.cloud.coolify, core.coolify_site, respx. Used by: pytest.
"""

import socket
from typing import Any

import httpx
import pytest
import respx

from core.coolify_site import COOLIFY_CLOUD, CoolifyUrlInvalid, clean_coolify_url
from core.findings import Severity
from worker.jobs.cloud import coolify
from worker.jobs.cloud.base import CloudError
from worker.jobs.cloud.coolify_http import VERSIONS_URL

HOST = "https://coolify.example.com"
API = f"{HOST}/api/v1"
TOKEN = "3|secret-token-value"
NEWEST = {"coolify": {"v4": {"version": "4.0.0-beta.460"}}}


@pytest.fixture(autouse=True)
def _dns(monkeypatch: pytest.MonkeyPatch) -> None:
    """Names under .example resolve to a public address; the guard checks every request."""
    real = socket.getaddrinfo

    def resolve(name: Any, port: Any, *a: Any, **kw: Any) -> Any:
        if str(name).endswith(".example.com") or name == "app.coolify.io":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.215.14", port or 443))]
        return real(name, port, *a, **kw)

    monkeypatch.setattr(socket, "getaddrinfo", resolve)


def _app(name: str, fqdn: str, **settings: Any) -> dict[str, Any]:
    return {
        "uuid": f"u-{name}",
        "name": name,
        "fqdn": fqdn,
        "build_pack": settings.pop("build_pack", "dockerimage"),
        "settings": {"is_force_https_enabled": True, **settings},
    }


def _api(
    apps: list[dict[str, Any]] | None = None,
    dbs: list[dict[str, Any]] | int = 0,
    servers: list[dict[str, Any]] | None = None,
    version: str = "4.0.0-beta.460",
) -> None:
    respx.get(f"{API}/applications").mock(return_value=httpx.Response(200, json=apps or []))
    db_answer = httpx.Response(dbs) if isinstance(dbs, int) and dbs else None
    respx.get(f"{API}/databases").mock(
        return_value=db_answer or httpx.Response(200, json=dbs or [])
    )
    respx.get(f"{API}/servers").mock(return_value=httpx.Response(200, json=servers or []))
    respx.get(f"{API}/version").mock(return_value=httpx.Response(200, text=version))
    respx.get(VERSIONS_URL).mock(return_value=httpx.Response(200, json=NEWEST))


def _ids(findings: list[Any]) -> list[str]:
    return sorted(f.check_id for f in findings)


@respx.mock
def test_a_public_database_and_one_without_a_backup() -> None:
    _api(
        dbs=[
            {"uuid": "d1", "name": "main", "database_type": "standalone-postgresql",
             "is_public": True, "public_port": 5432,
             "backup_configs": [{"enabled": True, "frequency": "daily"}]},
            {"uuid": "d2", "name": "orders", "database_type": "standalone-mysql",
             "is_public": False, "backup_configs": [{"enabled": False}]},
            {"uuid": "d3", "name": "cache", "database_type": "standalone-redis",
             "is_public": False, "backup_configs": []},
        ]
    )  # fmt: skip
    findings, data = coolify.check(TOKEN, HOST)
    assert _ids(findings) == ["cloud.coolify.no_backup.d2", "cloud.coolify.public_database.d1"]
    assert all(f.severity is Severity.medium for f in findings)
    assert data["databases"][2] == {
        "name": "cache",
        "type": "standalone-redis",
        "public": False,
        "backed_up": None,  # Coolify doesn't back up Redis: never flagged
    }


@respx.mock
def test_apps_on_plain_http_without_forced_https_and_with_build_arguments() -> None:
    _api(
        apps=[
            _app("plain", "http://plain.example.com"),
            _app("loose", "https://loose.example.com", is_force_https_enabled=False),
            _app("args", "https://args.example.com", build_pack="nixpacks",
                 use_build_secrets=False),
            _app("fine", "https://fine.example.com,https://www.fine.example.com",
                 build_pack="dockerfile", use_build_secrets=True),
            _app("image", "https://image.example.com", use_build_secrets=False),
        ]
    )  # fmt: skip
    findings, data = coolify.check(TOKEN, HOST)
    assert _ids(findings) == [
        "cloud.coolify.build_args.u-args",
        "cloud.coolify.no_force_https.u-loose",
        "cloud.coolify.no_https.u-plain",
    ]
    assert all(f.severity is Severity.info for f in findings)
    hosts = {e["address"] for e in data["found"]}
    assert "https://www.fine.example.com" in hosts and "https://plain.example.com" in hosts


@respx.mock
def test_an_instance_behind_the_newest_release() -> None:
    _api(version="4.0.0-beta.420.6")
    findings, data = coolify.check(TOKEN, HOST)
    assert _ids(findings) == ["cloud.coolify.outdated"]
    assert findings[0].evidence == {"version": "4.0.0-beta.420.6", "latest": "4.0.0-beta.460"}
    assert data["watch"]["version"]["value"] == "4.0.0-beta.420.6"


def test_versions_sort_like_coolify_releases() -> None:
    key = coolify.version_key
    assert key("4.0.0-beta.420.6") < key("4.0.0-beta.460") < key("4.0.0") < key("4.1.0")  # type: ignore[operator]
    assert key("not a version") is None


@respx.mock
def test_an_unreadable_version_file_is_not_read_never_a_guess() -> None:
    _api(version="4.0.0-beta.1")
    respx.get(VERSIONS_URL).mock(return_value=httpx.Response(503))
    findings, data = coolify.check(TOKEN, HOST)
    assert findings == []
    assert data["skipped"] == [
        {"check": "Newest version", "needs": "", "ids": ["cloud.coolify.outdated"]}
    ]


@respx.mock
def test_servers_with_a_public_address_are_listed_for_find_your_apps() -> None:
    _api(
        servers=[
            {"name": "box", "ip": "203.0.114.9"},
            {"name": "local", "ip": "host.docker.internal"},
        ]
    )
    _, data = coolify.check(TOKEN, HOST)
    assert [e for e in data["found"] if e["kind"] == "server"] == [
        {"kind": "server", "name": "box", "address": "203.0.114.9"}
    ]


@respx.mock
def test_a_token_that_cant_read_databases_keeps_the_rest() -> None:
    _api(apps=[_app("plain", "http://plain.example.com")], dbs=403)
    findings, data = coolify.check(TOKEN, HOST)
    assert _ids(findings) == ["cloud.coolify.no_https.u-plain"]
    assert data["skipped"][0]["check"] == "Databases"
    assert data["skipped"][0]["ids"] == [
        "cloud.coolify.public_database.",
        "cloud.coolify.no_backup.",
    ]


@respx.mock
def test_a_refused_token_fails_the_check_without_the_token() -> None:
    respx.get(f"{API}/applications").mock(return_value=httpx.Response(401))
    with pytest.raises(CloudError) as error:
        coolify.check(TOKEN, HOST)
    assert "API access" in str(error.value) and TOKEN not in str(error.value)


@respx.mock
def test_a_redirect_is_not_followed() -> None:
    respx.get(f"{API}/applications").mock(
        return_value=httpx.Response(302, headers={"Location": "https://evil.example.com/"})
    )
    with pytest.raises(CloudError, match="redirect"):
        coolify.check(TOKEN, HOST)


@respx.mock
def test_only_get_is_sent_and_the_token_goes_only_to_the_saved_host() -> None:
    _api(apps=[_app("plain", "http://plain.example.com")])
    coolify.check(TOKEN, HOST)
    for call in respx.calls:
        assert call.request.method == "GET"
        sent = call.request.headers.get("Authorization")
        if call.request.url.host == "coolify.example.com":
            assert sent == f"Bearer {TOKEN}"
        else:
            assert sent is None  # Coolify's version file gets no token


def test_the_address_is_https_public_and_coolify_cloud_when_empty() -> None:
    assert clean_coolify_url("") == COOLIFY_CLOUD
    assert clean_coolify_url("https://Coolify.Example.com/") == "https://coolify.example.com"
    for bad in (
        "http://coolify.example.com",
        "https://user:pw@coolify.example.com",
        "https://127.0.0.1",
        "https://10.0.0.5:8000",
        "https://coolify.example.com/?x=1",
    ):
        with pytest.raises(CoolifyUrlInvalid):
            clean_coolify_url(bad)


def test_a_saved_address_that_resolves_inside_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    def inside(name: Any, port: Any, *a: Any, **kw: Any) -> Any:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.1.10", port or 443))]

    monkeypatch.setattr(socket, "getaddrinfo", inside)
    with pytest.raises(CoolifyUrlInvalid):
        clean_coolify_url("https://coolify.sneaky.example", resolve=True)
