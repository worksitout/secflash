"""Tailscale: the devices of the tailnet, its access policy and its auth keys. Flags devices whose
key never expires, whose key has expired, or that haven't been seen for 60 days, a policy that
lets every device reach every port, and reusable auth keys. The tailnet's settings (device
approval, HTTPS certificates, key expiry length) and MagicDNS are kept to show what changed.
Only GET is sent, plus one POST to Tailscale's token address when an OAuth client is used.
Device owners are email addresses: they are never read or kept.

Auth: an API access token (tskey-api-, the owner's rights) as a Bearer token, or an OAuth client
(tskey-client- secret plus its client ID) traded for a one-hour token at /api/v2/oauth/token
(https://tailscale.com/docs/features/oauth-clients), with read scopes only
(https://tailscale.com/docs/reference/trust-credentials).
API (base https://api.tailscale.com/api/v2, tailnet "-" is the token's own; the published API
description is https://api.tailscale.com/api/v2?outputOpenapiSchema=true):
GET /tailnet/-/devices (devices:core:read), GET /tailnet/-/acl with Accept: application/json
(policy_file:read), GET /tailnet/-/keys?all=true (auth_keys:read), GET /tailnet/-/settings
(feature_settings:read; httpsEnabled needs networking_settings:read), GET
/tailnet/-/dns/preferences (dns:read).

Uses: worker.jobs.cloud (base, tailscale_policy, watch). Used by: worker.jobs.cloud.
"""

from datetime import UTC, datetime, timedelta
from functools import partial
from typing import Any

import httpx

from core.findings import FindingIn, Severity
from worker.jobs.cloud.base import TIMEOUT, CloudError, Refused, Skipped, api_client, finding
from worker.jobs.cloud.base import get_json as _get_json
from worker.jobs.cloud.tailscale_policy import allows_all
from worker.jobs.cloud.watch import Watch, switch

BASE = "https://api.tailscale.com/api/v2/"
OAUTH_URL = "https://api.tailscale.com/api/v2/oauth/token"
CLIENT_PREFIX = "tskey-client-"
STALE = timedelta(days=60)
MAX_DEVICES = 1000


def access_token(secret: str, client_id: str) -> str:
    """The token to send: an API access token as it is, or an OAuth client's one-hour token."""
    if not secret.startswith(CLIENT_PREFIX):
        return secret
    if not client_id:
        raise CloudError("An OAuth client secret needs its client ID. Add it on the card.")
    try:
        with httpx.Client(timeout=TIMEOUT, follow_redirects=False, trust_env=False) as c:
            r = c.post(
                OAUTH_URL,
                data={
                    "client_id": client_id,
                    "client_secret": secret,
                    "grant_type": "client_credentials",
                },
            )
    except httpx.HTTPError as exc:
        raise CloudError(f"Couldn't reach Tailscale: {type(exc).__name__}") from exc
    if r.status_code in (400, 401, 403):
        raise Refused(
            f"Tailscale refused the OAuth client (HTTP {r.status_code}). Check the client ID "
            "and secret on the card."
        )
    try:
        token = r.json().get("access_token") if r.status_code == 200 else None
    except ValueError:
        token = None
    if not isinstance(token, str) or not token:
        raise CloudError(f"Tailscale answered HTTP {r.status_code} for its token address.")
    return token


def _when(value: Any) -> datetime | None:
    try:
        when = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return when if when.tzinfo else when.replace(tzinfo=UTC)


def _device_findings(device: dict[str, Any], now: datetime) -> list[FindingIn]:
    if device.get("isExternal") is True:  # shared in from another tailnet: not ours to fix
        return []
    did = device.get("nodeId") or device.get("id")
    name = str(device.get("hostname") or device.get("name") or did)
    where = f"tailscale:{name}"
    evidence = {"os": str(device.get("os") or "")}
    out: list[FindingIn] = []
    if device.get("keyExpiryDisabled") is True:
        out.append(
            finding(
                f"cloud.tailscale.key_expiry_off.{did}",
                Severity.info,
                f"{name}: key expiry is off",
                where,
                "This device never has to log in again, so a stolen copy of it stays in.",
                "In Tailscale's Machines page, open the device's menu and choose Enable key "
                "expiry.",
                evidence,
            )
        )
    expires = _when(device.get("expires"))
    if device.get("keyExpiryDisabled") is False and expires and expires < now:
        out.append(
            finding(
                f"cloud.tailscale.key_expired.{did}",
                Severity.info,
                f"{name}: key has expired",
                where,
                "The device is cut off until someone logs it in again.",
                "Log the device in again, or remove it from the Machines page.",
                {**evidence, "expired": expires.date().isoformat()},
            )
        )
    seen = _when(device.get("lastSeen"))
    if device.get("connectedToControl") is False and seen and seen < now - STALE:
        out.append(
            finding(
                f"cloud.tailscale.stale_device.{did}",
                Severity.info,
                f"{name} hasn't been seen for 60 days",
                where,
                "An old device still in the tailnet keeps whatever access it had.",
                "Remove it from the Machines page if it's gone.",
                {**evidence, "last_seen": seen.date().isoformat()},
            )
        )
    return out


def _key_findings(key: dict[str, Any], now: datetime) -> list[FindingIn]:
    create = ((key.get("capabilities") or {}).get("devices") or {}).get("create") or {}
    expires = _when(key.get("expires"))
    gone = key.get("invalid") is True or key.get("revoked") or (expires and expires < now)
    if key.get("keyType") != "auth" or gone or create.get("reusable") is not True:
        return []
    kid = key.get("id")
    return [
        finding(
            f"cloud.tailscale.reusable_key.{kid}",
            Severity.info,
            "Reusable Tailscale auth key",
            f"tailscale:key {kid}",
            "Anyone who has this key can add as many devices as they like until it expires.",
            "In Tailscale, Settings, Keys: revoke it and use one-off or ephemeral keys.",
            {
                "expires": expires.date().isoformat() if expires else "",
                "preauthorized": create.get("preauthorized") is True,
                "ephemeral": create.get("ephemeral") is True,
            },
        )
    ]


def _policy_finding(policy: Any) -> list[FindingIn]:
    if not allows_all(policy):
        return []
    return [
        finding(
            "cloud.tailscale.allow_all",
            Severity.medium,
            "Tailscale policy lets every device reach every port",
            "tailscale:policy",
            "The access policy accepts any device to any port, so one compromised laptop "
            "reaches every server.",
            "In Tailscale, Access controls: replace the allow-all rule with rules per group "
            "and the ports they need.",
        )
    ]


def _get(client: httpx.Client, path: str, key: str = "") -> Any:
    out = _get_json(client, path)
    if key:
        out = (out or {}).get(key) if isinstance(out, dict) else None
        return [i for i in out or [] if isinstance(i, dict)]
    return out


def _watch_settings(watch: Watch, settings: dict[str, Any], dns: dict[str, Any]) -> None:
    switches = (
        ("devicesApprovalOn", "Device approval", True),
        ("httpsEnabled", "HTTPS certificates", False),
        ("usersApprovalOn", "User approval", True),
    )
    for key, title, notable in switches:
        if isinstance(settings.get(key), bool):
            watch.note(f"settings.{key}", title, switch(settings[key]), notable=notable)
    if isinstance(settings.get("devicesKeyDurationDays"), int):
        days = str(settings["devicesKeyDurationDays"])
        watch.note("settings.devicesKeyDurationDays", "Key expiry (days)", days)
    if isinstance(dns.get("magicDNS"), bool):
        watch.note("dns.magicDNS", "MagicDNS", switch(dns["magicDNS"]))


def check(
    secret: str, client_id: str = "", now: datetime | None = None
) -> tuple[list[FindingIn], dict[str, Any]]:
    now = now or datetime.now(UTC)
    skipped, watch = Skipped(), Watch()
    token = access_token(secret, client_id.strip())
    with api_client(BASE, token) as client:
        client.headers["Accept"] = "application/json"
        devices = _get(client, "tailnet/-/devices", "devices")[:MAX_DEVICES]
        policy = skipped.read(
            "Access policy",
            "policy_file:read",
            ("cloud.tailscale.allow_all",),
            partial(_get, client, "tailnet/-/acl"),
        )
        keys = skipped.read(
            "Auth keys",
            "auth_keys:read",
            ("cloud.tailscale.reusable_key.",),
            partial(_get, client, "tailnet/-/keys?all=true", "keys"),
        )
        settings = skipped.try_read(
            "Tailnet settings",
            "feature_settings:read",
            (),
            partial(_get, client, "tailnet/-/settings"),
        )
        dns = skipped.try_read(
            "DNS preferences", "dns:read", (), partial(_get, client, "tailnet/-/dns/preferences")
        )
    findings = [f for d in devices for f in _device_findings(d, now)]
    findings += [f for k in keys or [] for f in _key_findings(k, now)]
    if policy is not None:
        findings += _policy_finding(policy)
        watch.note(
            "policy.allow_all",
            "Policy allows every device to every port",
            switch(allows_all(policy)),
            notable=True,
        )
    _watch_settings(
        watch, settings if isinstance(settings, dict) else {}, dns if isinstance(dns, dict) else {}
    )
    data = {
        "devices": len(devices),
        "auth_keys": len([k for k in keys or [] if k.get("keyType") == "auth"]),
        "skipped": skipped.as_data(),
        "watch": watch.as_data(),
        "found": [],
    }
    return findings, data
