"""Tests for the Tailscale integration through a fake API shaped from Tailscale's published API
description: devices with key expiry off, an expired key, not seen for 60 days, shared-in devices
left alone, the allow-all policy (acls and grants) and narrower ones, reusable auth keys, the
OAuth client traded for a token, a token without the policy scope, settings kept only as changes,
owners' email addresses never kept, and only GET sent besides the token exchange.

Uses: worker.jobs.cloud (tailscale, tailscale_policy), respx. Used by: pytest.
"""

from datetime import UTC, datetime
from typing import Any

import httpx
import pytest
import respx

from core.findings import Severity
from worker.jobs.cloud import tailscale
from worker.jobs.cloud.base import CloudError
from worker.jobs.cloud.tailscale_policy import allows_all

API = "https://api.tailscale.com/api/v2/tailnet/-"
NOW = datetime(2026, 12, 2, tzinfo=UTC)
TOKEN = "tskey-api-kSECRET-0123456789"
OPEN_ACL = {"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]}
NARROW = {"acls": [{"action": "accept", "src": ["group:admins"], "dst": ["tag:server:22"]}]}


def _device(name: str, **over: Any) -> dict[str, Any]:
    return {
        "nodeId": f"n{name}",
        "hostname": name,
        "user": "someone@example.com",
        "os": "linux",
        "keyExpiryDisabled": False,
        "expires": "2027-03-01T00:00:00Z",
        "connectedToControl": True,
        "isExternal": False,
        **over,
    }


def _api(
    devices: list[dict[str, Any]] | None = None,
    policy: Any = None,
    keys: list[dict[str, Any]] | None = None,
    acl_status: int = 200,
) -> None:
    respx.get(f"{API}/devices").mock(
        return_value=httpx.Response(200, json={"devices": devices or []})
    )
    respx.get(f"{API}/acl").mock(
        return_value=httpx.Response(acl_status, json=policy if policy is not None else NARROW)
    )
    respx.get(f"{API}/keys").mock(return_value=httpx.Response(200, json={"keys": keys or []}))
    respx.get(f"{API}/settings").mock(
        return_value=httpx.Response(200, json={"devicesApprovalOn": False, "httpsEnabled": True})
    )
    respx.get(f"{API}/dns/preferences").mock(
        return_value=httpx.Response(200, json={"magicDNS": True})
    )


def _ids(findings: list[Any]) -> list[str]:
    return sorted(f.check_id for f in findings)


@respx.mock
def test_devices_with_expiry_off_an_expired_key_or_long_gone() -> None:
    _api(
        [
            _device("server", keyExpiryDisabled=True),
            _device("laptop", expires="2026-11-01T00:00:00Z"),
            _device("old", connectedToControl=False, lastSeen="2026-08-01T00:00:00Z"),
            _device("recent", connectedToControl=False, lastSeen="2026-11-20T00:00:00Z"),
            _device("shared", keyExpiryDisabled=True, isExternal=True),
        ]
    )
    findings, data = tailscale.check(TOKEN, now=NOW)
    assert _ids(findings) == [
        "cloud.tailscale.key_expired.nlaptop",
        "cloud.tailscale.key_expiry_off.nserver",
        "cloud.tailscale.stale_device.nold",
    ]
    assert all(f.severity is Severity.info for f in findings)
    assert data["devices"] == 5
    assert "someone@example.com" not in str(data) + str([f.model_dump() for f in findings])


@respx.mock
def test_an_allow_all_policy_is_flagged_and_watched() -> None:
    _api(policy=OPEN_ACL)
    findings, data = tailscale.check(TOKEN, now=NOW)
    assert _ids(findings) == ["cloud.tailscale.allow_all"]
    assert findings[0].severity is Severity.medium
    assert data["watch"]["policy.allow_all"]["value"] == "on"
    acl = next(c for c in respx.calls if c.request.url.path.endswith("/acl"))
    assert acl.request.headers["Accept"] == "application/json"


def test_only_the_plain_allow_all_forms_count() -> None:
    assert allows_all(OPEN_ACL)
    assert allows_all({"acls": [{"action": "accept", "users": ["*"], "ports": ["*:*"]}]})
    assert allows_all({"grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}]})
    assert not allows_all(NARROW)
    assert not allows_all({"grants": [{"src": ["*"], "dst": ["*"], "ip": ["tcp:443"]}]})
    assert not allows_all({"acls": [{"action": "accept", "src": ["*"], "dst": ["tag:web:443"]}]})
    assert not allows_all({})  # no rules section: not guessed
    assert not allows_all("not a policy")


@respx.mock
def test_reusable_auth_keys_that_are_still_valid() -> None:
    reusable = {"devices": {"create": {"reusable": True, "preauthorized": True}}}
    _api(
        keys=[
            {"id": "k1", "keyType": "auth", "expires": "2027-01-01T00:00:00Z",
             "capabilities": reusable},
            {"id": "k2", "keyType": "auth", "expires": "2026-11-01T00:00:00Z",
             "capabilities": reusable},
            {"id": "k3", "keyType": "auth", "expires": "2027-01-01T00:00:00Z",
             "capabilities": {"devices": {"create": {"reusable": False}}}},
            {"id": "k4", "keyType": "api", "expires": "2027-01-01T00:00:00Z"},
            {"id": "k5", "keyType": "auth", "invalid": True, "capabilities": reusable},
        ]
    )  # fmt: skip
    findings, _ = tailscale.check(TOKEN, now=NOW)
    assert _ids(findings) == ["cloud.tailscale.reusable_key.k1"]
    assert findings[0].evidence["preauthorized"] is True
    keys = next(c for c in respx.calls if c.request.url.path.endswith("/keys"))
    assert keys.request.url.params["all"] == "true"


@respx.mock
def test_a_token_without_the_policy_scope_keeps_the_rest() -> None:
    _api([_device("server", keyExpiryDisabled=True)], acl_status=403)
    findings, data = tailscale.check(TOKEN, now=NOW)
    assert _ids(findings) == ["cloud.tailscale.key_expiry_off.nserver"]
    assert data["skipped"] == [
        {
            "check": "Access policy",
            "needs": "policy_file:read",
            "ids": ["cloud.tailscale.allow_all"],
        }
    ]


@respx.mock
def test_settings_and_magic_dns_are_kept_as_changes_only() -> None:
    _api()
    findings, data = tailscale.check(TOKEN, now=NOW)
    assert findings == []
    assert data["watch"]["settings.devicesApprovalOn"]["value"] == "off"
    assert data["watch"]["settings.httpsEnabled"]["value"] == "on"
    assert data["watch"]["dns.magicDNS"]["value"] == "on"


@respx.mock
def test_an_oauth_client_is_traded_for_a_token() -> None:
    secret = "tskey-client-kABC-SECRETPART"
    exchange = respx.post(tailscale.OAUTH_URL).mock(
        return_value=httpx.Response(200, json={"access_token": "short-lived", "expires_in": 3600})
    )
    _api()
    tailscale.check(secret, "kABC", now=NOW)
    form = exchange.calls[0].request.content.decode()
    assert "client_id=kABC" in form and "grant_type=client_credentials" in form
    devices = next(c for c in respx.calls if c.request.url.path.endswith("/devices"))
    assert devices.request.headers["Authorization"] == "Bearer short-lived"
    assert {c.request.method for c in respx.calls if c is not exchange.calls[0]} == {"GET"}


def test_an_oauth_secret_needs_its_client_id() -> None:
    with pytest.raises(CloudError, match="client ID"):
        tailscale.check("tskey-client-kABC-SECRETPART", "", now=NOW)


@respx.mock
def test_a_refused_oauth_client_never_shows_the_secret() -> None:
    respx.post(tailscale.OAUTH_URL).mock(return_value=httpx.Response(401))
    with pytest.raises(CloudError) as error:
        tailscale.check("tskey-client-kABC-SECRETPART", "kABC", now=NOW)
    assert "SECRETPART" not in str(error.value)
