"""The code scan's route-reading step: walks the clone that is already there, reads the source
files routes can be declared in and hands each to core.repo_routes. Files are only read, never
run. A repo is outside input: symlinks are never followed, big files and folders of installed
packages are skipped, the app's repo scope and .secflashignore apply, and both the files read and
the routes kept have a cap (the result says when one was hit). Only methods and paths are kept.
A problem here never fails the code scan: it is noted under the scan's scanners.
Uses: core.repo_routes, core.repo_scope, worker.jobs.repo_scan (the shared file rules).
Used by: worker.jobs.code_scan, tests.
"""

import os
from pathlib import Path
from typing import Any

from core import repo_routes
from core.repo_scope import path_in_scope
from worker.jobs.repo_scan import MAX_FILE_BYTES, SKIP_DIRS, storable

MAX_FILES = 5000
MAX_ROUTES = 500
ORDER = {m: i for i, m in enumerate((*repo_routes.METHODS, "Any"))}


def _read(path: Path) -> str | None:
    with path.open("rb") as fh:
        raw = fh.read(MAX_FILE_BYTES + 1)
    return None if len(raw) > MAX_FILE_BYTES else raw.decode("utf-8", "replace")


def read_routes(root: Path, include: list[str], exclude: list[str]) -> dict[str, Any]:
    """{"endpoints": [{"method", "path"}], "files": read, "capped": a cap cut it short}."""
    found: dict[str, set[str]] = {}
    files = 0
    unread = 0  # route files past MAX_FILES
    dropped: set[str] = set()  # routes past MAX_ROUTES
    capped = False
    for folder, dirs, names in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(names):
            path = Path(folder) / name
            rel = path.relative_to(root).as_posix()
            if not (storable(rel) and repo_routes.wanted(rel)):
                continue
            if not path_in_scope(rel, include, exclude) or path.is_symlink() or not path.is_file():
                continue
            if files >= MAX_FILES:
                capped = True
                unread += 1  # keep walking only to count what the cap left out
                continue
            text = _read(path)
            files += 1
            if text is None:
                continue
            for method, route in repo_routes.read(rel, text):
                if route in found or len(found) < MAX_ROUTES:
                    found.setdefault(route, set()).add(method)
                else:
                    capped = True
                    dropped.add(route)
    endpoints = [
        {"method": ", ".join(sorted(methods, key=lambda m: ORDER.get(m, 99))), "path": route}
        for route, methods in sorted(found.items())
    ]
    return {
        "endpoints": endpoints,
        "files": files,
        "capped": capped,
        "files_left_out": unread,
        "routes_left_out": len(dropped),
    }


def scan(root: Path, include: list[str], exclude: list[str]) -> tuple[dict[str, Any] | None, str]:
    """The routes the repo declares, and what happened, for the scanners list."""
    try:
        found = read_routes(root, include, exclude)
    except (OSError, ValueError, RecursionError) as exc:
        return None, f"failed: {str(exc)[:200]}"
    count = len(found["endpoints"])
    cut = []
    if found["files_left_out"]:
        n, m = found["files"], found["files"] + found["files_left_out"]
        cut.append(f"read {n:,} of {m:,} route files")
    if found["routes_left_out"]:
        cut.append(f"kept {count:,} of {count + found['routes_left_out']:,} routes")
    more = f" ({'; '.join(cut)})" if cut else ""
    return found, f"ran: {count} API endpoint{'' if count == 1 else 's'} read{more}"
