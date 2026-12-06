"""Who owns a domain: looks hosts up in the third-party-web entity list (MIT), and tells
first-party from third-party requests.

Uses: worker/data/third-party-web/entities.json. Used by: worker.jobs.page_visit.
"""

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

DATA = Path(__file__).resolve().parent.parent / "data" / "third-party-web" / "entities.json"


@lru_cache
def _index() -> tuple[dict[str, dict[str, Any]], list[tuple[str, dict[str, Any]]]]:
    exact: dict[str, dict[str, Any]] = {}
    wild: list[tuple[str, dict[str, Any]]] = []
    for ent in json.loads(DATA.read_text(encoding="utf-8")):
        info = {
            "name": ent["name"],
            "category": ent.get("category", ""),
            "company": ent.get("company", ent["name"]),
        }
        for d in ent.get("domains", []):
            d = d.lower()
            if d.startswith("*."):
                wild.append((d[2:], info))
            else:
                exact[d] = info
    wild.sort(key=lambda x: -len(x[0]))
    return exact, wild


def entity_for(host: str) -> dict[str, Any] | None:
    host = host.lower().rstrip(".")
    exact, wild = _index()
    if host in exact:
        return exact[host]
    for suffix, info in wild:
        if host == suffix or host.endswith("." + suffix):
            return info
    return None


def site_key(host: str) -> str:
    """Approximate registrable domain: example.com, or example.co.uk for short 2nd levels."""
    labels = host.lower().rstrip(".").split(".")
    if len(labels) <= 2 or all(p.isdigit() for p in labels):
        return host.lower()
    if len(labels[-1]) == 2 and len(labels[-2]) <= 3:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def is_third_party(host: str, app_host: str) -> bool:
    return site_key(host) != site_key(app_host)
