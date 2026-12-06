"""Tests for the upkeep that bounds memory and disk for scripts: a visit holds only as many
script bodies as the JS checks read, and cached scripts nothing rewrote for a week are deleted.

Uses: worker.maintenance, worker.jobs.js_cache. Used by: pytest.
"""

import os
import time
from typing import Any

from worker.jobs.js_cache import MAX_JS_BYTES, MAX_JS_FILES, js_cache_path, kept_body
from worker.maintenance import prune_js_cache


def test_visit_holds_at_most_max_js_files_bodies() -> None:
    scripts: list[dict[str, Any]] = []
    for i in range(MAX_JS_FILES + 5):
        scripts.append({"body": kept_body(scripts, f"script {i}".encode())})
    assert sum(1 for s in scripts if s["body"]) == MAX_JS_FILES
    assert len(kept_body([], b"x" * (MAX_JS_BYTES + 10))) == MAX_JS_BYTES


def test_prune_deletes_only_week_old_scripts() -> None:
    cache = js_cache_path()
    cache.mkdir(parents=True, exist_ok=True)
    now = time.time()
    old, fresh = cache / "old.js", cache / "fresh.js"
    old.write_bytes(b"a")
    fresh.write_bytes(b"b")
    week_ago = now - 8 * 24 * 3600
    os.utime(old, (week_ago, week_ago))
    assert prune_js_cache(now=now) == 1
    assert not old.exists() and fresh.exists()


def test_prune_without_cache_folder() -> None:
    assert prune_js_cache() == 0
