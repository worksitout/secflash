"""The worker's JS cache: the folder where the page visit saves script bodies (named by SHA-256)
for the JS and RE checks to read, and how much of them it holds.
Uses: core.config. Used by: worker.jobs.page_visit, worker.jobs.js_checks,
worker.jobs.re_exposure.static, worker.jobs.re_exposure.probe, worker.maintenance (prune).
"""

from pathlib import Path
from typing import Any

from core.config import get_settings

MAX_JS_BYTES = 5_000_000
MAX_JS_FILES = 80


def js_cache_path() -> Path:
    """Where the cache lives, without creating it (the prune skips a missing folder)."""
    return Path(get_settings().data_dir) / "js-cache"


def js_cache_dir() -> Path:
    d = js_cache_path()
    d.mkdir(parents=True, exist_ok=True)
    return d


def kept_body(scripts: list[dict[str, Any]], body: bytes) -> bytes:
    """The part of a script body to hold for the JS checks: only as many as they will read stay
    in memory, so a page with hundreds of scripts doesn't hold them all until the visit ends."""
    if sum(1 for s in scripts if s["body"]) >= MAX_JS_FILES:
        return b""
    return body[:MAX_JS_BYTES]
