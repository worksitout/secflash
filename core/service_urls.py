"""Addresses of chat and tracker services a person types, where a saved key or token is sent: a
Matrix homeserver, a self-hosted Plane, and the Google Chat webhook (whose own host is fixed).
A typed base address is checked the way a scan target is (core.targets: https only, no internal
names, no private or local addresses; with DNS when saved), the same rule as a self-hosted
GitLab (core.repo_hosts.clean_gitlab_url); every request to it goes through the guard again.

Uses: core.targets. Used by: app.services.settings, worker.jobs.chat_channels,
worker.jobs.trackers (plane, connect).
"""

import re
from urllib.parse import urlsplit

from core.targets import TargetBlocked, check_url, check_url_resolved

PLANE_CLOUD_API = "https://api.plane.so"
PLANE_CLOUD_WEB = "https://app.plane.so"
# https://developers.google.com/workspace/chat/quickstart/webhooks: the space's webhook is
# https://chat.googleapis.com/v1/spaces/SPACE_ID/messages?key=KEY&token=TOKEN
GOOGLE_CHAT = re.compile(
    r"https://chat\.googleapis\.com/v1/spaces/[A-Za-z0-9_-]{1,100}/messages\?[A-Za-z0-9_=&%.-]+"
)
# A Matrix room ID (https://spec.matrix.org/latest/appendices/#room-ids): !opaque:server, or
# from room version 12 on only ! and a hash, with no server part.
MATRIX_ROOM = re.compile(r"![A-Za-z0-9._=/+-]{1,255}(?::[A-Za-z0-9.:\[\]-]{1,255})?")


class ServiceUrlInvalid(ValueError):
    """Says what the address has to look like; never repeats the address."""


def clean_base_url(value: str, name: str, example: str, *, resolve: bool = False) -> str:
    """A service's base address as https://host[:port][/path], no trailing slash. https only,
    no login part, query or fragment; the host passes the SSRF guard (resolve=True also looks it
    up and refuses private addresses)."""
    raw = value.strip().rstrip("/")
    try:
        parts = urlsplit(raw)
        port = parts.port
    except ValueError as exc:
        raise ServiceUrlInvalid(f"The {name} address looks like {example}.") from exc
    if parts.scheme.lower() != "https" or not parts.hostname:
        raise ServiceUrlInvalid(f"The {name} address starts with https://.")
    if parts.username or parts.password or parts.query or parts.fragment:
        raise ServiceUrlInvalid(f"The {name} address is only the address: no login, ? or # part.")
    if not re.fullmatch(r"(?:/[A-Za-z0-9_.-]+)*", parts.path) or ".." in parts.path:
        raise ServiceUrlInvalid(f"The {name} address looks like {example}.")
    ports = [port] if port else []
    try:
        if resolve:
            check_url_resolved(raw, ports)
        else:
            check_url(raw, ports)
    except TargetBlocked as exc:
        raise ServiceUrlInvalid(
            f"That {name} address can't be used: {exc}. SecFlash only reaches public addresses."
        ) from exc
    netloc = parts.hostname.lower() + (f":{port}" if port and port != 443 else "")
    return f"https://{netloc}{parts.path}"


def clean_matrix_homeserver(value: str, *, resolve: bool = False) -> str:
    return clean_base_url(value, "homeserver", "https://matrix-client.matrix.org", resolve=resolve)


def clean_plane_url(value: str, *, resolve: bool = False) -> str:
    """A self-hosted Plane's address; empty is Plane Cloud's API."""
    if not value.strip():
        return PLANE_CLOUD_API
    return clean_base_url(value, "Plane", "https://plane.example.com", resolve=resolve)


def plane_web(api_base: str) -> str:
    """Where people open Plane: app.plane.so for the cloud, else the self-hosted address."""
    return PLANE_CLOUD_WEB if api_base == PLANE_CLOUD_API else api_base


def check_google_chat_url(value: str) -> str:
    """A Google Chat space's incoming webhook address, or ServiceUrlInvalid."""
    url = value.strip()
    if not GOOGLE_CHAT.fullmatch(url):
        raise ServiceUrlInvalid(
            "A Google Chat webhook looks like https://chat.googleapis.com/v1/spaces/.../messages"
            "?key=...&token=..."
        )
    return url


def check_matrix_room(value: str) -> str:
    room = value.strip()
    if not MATRIX_ROOM.fullmatch(room):
        raise ServiceUrlInvalid(
            "A Matrix room ID looks like !AbCdEf123:matrix.org (Room settings → Advanced)."
        )
    return room
