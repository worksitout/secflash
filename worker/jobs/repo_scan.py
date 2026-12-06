"""The repo scan's step inside the code scan: reads the listed files from the clone that's already
there and hands them to core.repo_scan.detect. No tool runs and nothing from the repo is executed.

A repo is outside input: symlinks are never followed, big files and folders of installed packages
are skipped, the app's repo scope applies, and the number of files read has a cap (a repo past it
may show fewer services; the page says "We didn't find", which stays true). A problem here never
fails the code scan: it is noted under the scan's scanners, and the page keeps saying nothing yet.

Uses: core.repo_scan.detect, core.repo_scope. Used by: worker.jobs (code_scan, and cloud_setup,
code_agents and code_rules for the caps and read_small), tests.
"""

import os
from pathlib import Path
from typing import Any

from core.repo_scan.detect import detect, needs_content, wanted
from core.repo_scope import path_in_scope

MAX_FILE_BYTES = 512_000
MAX_FILES = 1000
SKIP_DIRS = {".git", "node_modules", "vendor", ".venv", "venv", "__pycache__", ".terraform"}


def storable(path: str) -> bool:
    """A repo path with bytes that aren't UTF-8 can't go in a JSON column, so it isn't kept."""
    try:
        path.encode()
    except UnicodeEncodeError:
        return False
    return True


def read_small(path: Path) -> str | None:
    """The text of one repo file, or None for a symlink, a non-file or one over the size cap."""
    if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_FILE_BYTES:
        return None
    return path.read_text(encoding="utf-8", errors="replace")


def _read(path: Path) -> str | None:
    with path.open("rb") as fh:
        raw = fh.read(MAX_FILE_BYTES + 1)
    return None if len(raw) > MAX_FILE_BYTES else raw.decode("utf-8", "replace")


def read_files(root: Path, include: list[str], exclude: list[str]) -> dict[str, str]:
    """The files the repo scan looks at: repo path to content, "" for one that counts by name."""
    out: dict[str, str] = {}
    for folder, dirs, names in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(names):
            path = Path(folder) / name
            rel = path.relative_to(root).as_posix()
            if not (storable(rel) and wanted(rel) and path_in_scope(rel, include, exclude)):
                continue
            if path.is_symlink() or not path.is_file():
                continue
            text = _read(path) if needs_content(rel) else ""
            if text is None:
                continue
            if len(out) >= MAX_FILES:
                return out
            out[rel] = text
    return out


def scan(root: Path, include: list[str], exclude: list[str]) -> tuple[dict[str, Any] | None, str]:
    """What the repo uses, and what happened, for the scanners list."""
    try:
        found = detect(read_files(root, include, exclude))
    except (OSError, ValueError, RecursionError) as exc:
        return None, f"failed: {str(exc)[:200]}"
    count = len(found["services"])
    return found, f"ran: {count} service{'' if count == 1 else 's'} found"
