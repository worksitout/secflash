"""What a cookie is for and who sets it, by its name: the Open Cookie Database (Apache-2.0), cut
down to the name, the product, the purpose and the company (worker/data/cookies/cookies.json,
built by scripts/build_label_data.py).
Uses: worker/data/cookies/cookies.json. Used by: worker.jobs.page_findings, worker.jobs.page_visit.
"""

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

DATA = Path(__file__).resolve().parent.parent / "data" / "cookies" / "cookies.json"
# A name prefix this short ("CT", "SR") would match unrelated cookies: such rows match exactly.
MIN_PREFIX = 4
TRACKING = ("Analytics", "Marketing")
PURPOSE_WORDS = {
    "Analytics": "analytics",
    "Marketing": "marketing and ads",
    "Functional": "site features",
    "Security": "security",
    "Necessary": "needed for the site to work",
    "Personalization": "personalisation",
}


@lru_cache
def _tables() -> tuple[dict[str, list[str]], list[tuple[str, list[str]]]]:
    try:
        doc = json.loads(DATA.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}, []
    exact = dict(doc.get("exact") or {})
    prefixes = []
    for name, entry in (doc.get("prefix") or {}).items():
        if len(name) >= MIN_PREFIX:
            prefixes.append((name, entry))
        else:
            exact.setdefault(name, entry)
    prefixes.sort(key=lambda p: -len(p[0]))  # the longest prefix wins
    return exact, prefixes


def cookie_info(name: str) -> dict[str, Any] | None:
    """{"product", "purpose", "company"} for a cookie name, or None when the list doesn't know it.
    An exact name wins over a prefix ("_ga" exact, "_ga_" for "_ga_ABC123")."""
    exact, prefixes = _tables()
    entry = exact.get(name)
    if entry is None:
        entry = next((e for p, e in prefixes if name.startswith(p)), None)
    if entry is None:
        return None
    product, purpose, company = (list(entry) + ["", "", ""])[:3]
    return {"product": product, "purpose": purpose, "company": company or product}


def purpose_words(purpose: str) -> str:
    return PURPOSE_WORDS.get(purpose, purpose.lower())


def cookie_label(name: str) -> dict[str, str]:
    """{"product", "used_for"} to keep with a cookie the visit saw; empty for an unknown name."""
    info = cookie_info(name)
    if info is None:
        return {}
    return {"product": info["product"], "used_for": purpose_words(info["purpose"])}
