"""The tags a public registry has for an image: a read-only, anonymous GET of the registry's own
tags list (registry v2 API), for picking a newer tag to compare. Only the fixed hosts below, one
per allow-listed registry; redirects are never followed and a "next page" link is taken only when
it is a path on the same host. No login is ever sent: where a registry wants a token for public
images, the anonymous one its own token address hands out is used, and only towards that registry.
Capped in time, bytes, pages and tags. Any failure is an empty list.
Uses: httpx. Used by: worker.jobs.cloud_setup.images, tests/test_cloud_setup_newer.py.
"""

import re
import time
from dataclasses import dataclass
from typing import Any

import httpx

HEADERS = {"User-Agent": "SecFlash (self-hosted)", "Accept": "application/json"}
MAX_BYTES = 4_000_000  # one answer; Docker Hub's list for node is under 1 MB
MAX_PAGES = 40
MAX_TAGS = 40_000
PAGE = 1000
TIME_BUDGET = 30.0  # seconds, for the whole list
_SCOPE = "scope=repository:{path}:pull"
_TAG = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")
_NEXT = re.compile(r'<([^>]+)>\s*;\s*rel="?next"?')


@dataclass(frozen=True)
class Source:
    api: str  # the registry's own host
    token: str = ""  # where it hands out an anonymous token for public images; "" when not needed


SOURCES = {
    "docker.io": Source(
        "https://registry-1.docker.io",
        "https://auth.docker.io/token?service=registry.docker.io&" + _SCOPE,
    ),
    "ghcr.io": Source("https://ghcr.io", "https://ghcr.io/token?service=ghcr.io&" + _SCOPE),
    "quay.io": Source("https://quay.io", "https://quay.io/v2/auth?service=quay.io&" + _SCOPE),
    "gcr.io": Source("https://gcr.io", "https://gcr.io/v2/token?service=gcr.io&" + _SCOPE),
    "public.ecr.aws": Source(
        "https://public.ecr.aws", "https://public.ecr.aws/token/?service=public.ecr.aws&" + _SCOPE
    ),
    "mcr.microsoft.com": Source("https://mcr.microsoft.com"),
}


def _client() -> httpx.Client:
    # trust_env off: no proxy and no ~/.netrc login from the worker's environment is ever used.
    return httpx.Client(
        timeout=httpx.Timeout(10, connect=5),
        headers=HEADERS,
        follow_redirects=False,
        trust_env=False,
    )


def _get(
    client: httpx.Client, url: str, headers: dict[str, str] | None = None
) -> tuple[dict[str, Any], str] | None:
    """One JSON answer and its Link header, or None when it isn't a 200 or is too big."""
    with client.stream("GET", url, headers=headers or {}) as r:
        if r.status_code != 200:
            return None
        raw = bytearray()
        for chunk in r.iter_bytes():
            raw += chunk
            if len(raw) > MAX_BYTES:
                return None
        link = r.headers.get("link", "")
    doc = httpx.Response(200, content=bytes(raw)).json()
    return (doc, link) if isinstance(doc, dict) else None


def _next(source: Source, link: str) -> str:
    """The next page's address when it is on the same host, else ""."""
    found = _NEXT.search(link)
    if found is None:
        return ""
    target = found[1].removeprefix(source.api)
    return source.api + target if target.startswith("/v2/") else ""


def _list(client: httpx.Client, source: Source, path: str) -> list[str]:
    headers = {}
    if source.token:
        answer = _get(client, source.token.format(path=path))
        doc = answer[0] if answer else {}
        token = doc.get("token") or doc.get("access_token")
        if not isinstance(token, str) or not token or len(token) > 16_384:
            return []
        headers = {"Authorization": f"Bearer {token}"}
    tags: list[str] = []
    url = f"{source.api}/v2/{path}/tags/list?n={PAGE}"
    deadline = time.monotonic() + TIME_BUDGET
    for _ in range(MAX_PAGES):
        answer = _get(client, url, headers)
        if answer is None:
            break
        doc, link = answer
        names = doc.get("tags")
        tags += [t for t in names if isinstance(t, str) and _TAG.fullmatch(t)] if names else []
        url = _next(source, link)
        if not url or len(tags) >= MAX_TAGS or time.monotonic() >= deadline:
            break
    return tags[:MAX_TAGS]


def list_tags(registry: str, path: str) -> list[str]:
    """The image's tags as its registry lists them; empty when it can't be told."""
    source = SOURCES.get(registry)
    if source is None:
        return []
    try:
        with _client() as client:
            return _list(client, source, path)
    except (httpx.HTTPError, ValueError, TypeError):
        return []
