"""The rules of the logged-in visit, as pure functions: which addresses it never asks for (the
deny-list: logout, delete, cancel, unsubscribe, pay, checkout), which
methods it sends, and which addresses look like they belong to one account (an ID, a UUID, a long
token, an email, the account's own values).
Uses: the standard library. Used by: worker.jobs.access (guard, crawl, replay, verdict).
"""

import re
from urllib.parse import parse_qsl, unquote_plus, urlsplit

# The visit only reads. OPTIONS is what a browser sends before a cross-origin read.
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
# A signed-in visit acts as a real user, so these would really happen. Matched anywhere in the
# path or query, and in a link's text, whatever separates the words.
DENY_WORDS = (
    "logout",
    "signout",
    "logoff",
    "signoff",
    "delete",
    "remove",
    "destroy",
    "cancel",
    "unsubscribe",
    "deactivate",
    "pay",
    "checkout",
)
_SEPARATORS = re.compile(r"[\s_\-+.]|%20")
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)
_HEX = re.compile(r"[0-9a-f]{16,}", re.I)
_TOKEN = re.compile(r"(?=[A-Za-z_-]*\d)(?=[\d_-]*[A-Za-z])[A-Za-z0-9_-]{20,}")
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+")
_NUMBER = re.compile(r"\d+")
ID_PARAMS = frozenset(
    {"id", "uid", "user", "user_id", "userid", "customer", "customer_id", "account", "account_id"}
    | {"member", "member_id", "owner", "owner_id", "email", "profile", "profile_id"}
)
MIN_OWN = 3  # an account value shorter than this matches by accident


def denied(text: str) -> str:
    """The deny-list word a path, query or link text holds, or "" when it has none."""
    squeezed = _SEPARATORS.sub("", text.lower())
    return next((word for word in DENY_WORDS if word in squeezed), "")


def denied_url(url: str) -> str:
    """The deny-list word in an address (the host name never counts)."""
    parts = urlsplit(url)
    return denied(unquote_plus(parts.path) + "?" + unquote_plus(parts.query))


def _id_kind(value: str) -> str:
    """What kind of ID one path segment or query value is, or ""."""
    if UUID.fullmatch(value):
        return "uuid"
    if value.isdigit():
        return "id"  # a year in a blog address counts too: asking for it again costs little
    if _HEX.fullmatch(value) or _TOKEN.fullmatch(value):
        return "token"
    if _EMAIL.fullmatch(value):
        return "email"
    return ""


def _query_value(value: str) -> str:
    """PostgREST writes a filter as "eq.<value>": the part after the operator is the value."""
    return value.split(".", 1)[1] if re.match(r"^[a-z]{2,5}\.", value) else value


def specific(url: str, own: list[str]) -> str:
    """Why an address looks like it belongs to one account: "id", "uuid", "token", "email" or
    "own value" (it holds one of the account's own values), or "" when nothing says so."""
    parts = urlsplit(url)
    text = unquote_plus(parts.path + "?" + parts.query).lower()
    if any(len(v) >= MIN_OWN and v.lower() in text for v in own):
        return "own value"
    for segment in unquote_plus(parts.path).split("/"):
        kind = _id_kind(segment)
        if kind:
            return kind
    for name, value in parse_qsl(parts.query):
        kind = _id_kind(_query_value(value))
        if kind in ("uuid", "token", "email") or (kind and name.lower() in ID_PARAMS):
            return kind
    return ""


def template(url: str) -> str:
    """An address with every ID replaced by {id}, so two accounts' own versions of one address
    (/orders/1001 and /orders/2002) compare as the same kind of address."""
    parts = urlsplit(url)
    path = "/".join("{id}" if _id_kind(unquote_plus(s)) else s for s in parts.path.split("/"))
    query = "&".join(
        f"{name}={'{id}' if _id_kind(_query_value(value)) else _NUMBER.sub('{n}', value)}"
        for name, value in sorted(parse_qsl(parts.query, keep_blank_values=True))
    )
    return f"{parts.scheme}://{parts.netloc.lower()}{path}" + (f"?{query}" if query else "")
