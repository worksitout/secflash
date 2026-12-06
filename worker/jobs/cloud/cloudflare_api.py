"""How Cloudflare's API answers, for the modules that read it: every page of a list, and the
`result` of a single read.

Uses: worker.jobs.cloud.base. Used by: worker.jobs.cloud (cloudflare, cloudflare_account,
cloudflare_people, cloudflare_found).
"""

from typing import Any

import httpx

from worker.jobs.cloud.base import get_json

BASE = "https://api.cloudflare.com/client/v4/"
MAX_PAGES = 20


def all_pages(client: httpx.Client, path: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    page = 1
    while page <= MAX_PAGES:
        body = get_json(client, path, {"page": page, "per_page": 100})
        out += body.get("result") or []
        if page >= int((body.get("result_info") or {}).get("total_pages") or 1):
            break
        page += 1
    return out


def result(client: httpx.Client, path: str, params: dict[str, Any] | None = None) -> Any:
    return get_json(client, path, params).get("result")
