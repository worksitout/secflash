"""How Vercel's API is asked, for the modules that read it: the team a request is for, and every
page of a list. Only ever GET.

Uses: worker.jobs.cloud.base. Used by: worker.jobs.cloud (vercel, vercel_account).
"""

from typing import Any

import httpx

from worker.jobs.cloud.base import get_json

BASE = "https://api.vercel.com/"
MAX_PAGES = 10


def scope(team_id: str, **params: Any) -> dict[str, Any]:
    """Query parameters for one request, with the team when there is one."""
    return {**params, "teamId": team_id} if team_id else params


def pages(client: httpx.Client, path: str, key: str, team_id: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    params = scope(team_id, limit=100)
    for _ in range(MAX_PAGES):
        body = get_json(client, path, params)
        out += body.get(key) or []
        after = (body.get("pagination") or {}).get("next")
        if not after:
            break
        params = {**params, "until": after}
    return out
