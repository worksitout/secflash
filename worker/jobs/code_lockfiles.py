"""Folders of a repo that have a package.json but no lockfile (and no workspace root's above): the
dependency scan reads lockfiles only, so these were not checked. The code scan reports them in its
notes as "not checked: no lockfile" instead of passing over them silently.
declared() reads the packages such a folder asks for (names and ranges as written), kept as data for
Inventory. Uses: os, core.repo_scope. Used by: worker.jobs.code_scan.
"""

import json
import os
from pathlib import Path
from typing import Any

from core.repo_scope import path_in_scope

LOCKFILES = frozenset(
    {
        "package-lock.json",
        "npm-shrinkwrap.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "bun.lock",
        "bun.lockb",
    }
)
SKIP_DIRS = {".git", "node_modules"}
MAX_LISTED = 50
MAX_PACKAGE_JSON = 1_000_000
MAX_PACKAGES = 100


def _has_dependencies(path: Path) -> bool:
    try:
        if path.is_symlink() or path.stat().st_size > MAX_PACKAGE_JSON:
            return False
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return isinstance(doc, dict) and any(
        doc.get(k) for k in ("dependencies", "devDependencies", "optionalDependencies")
    )


def _is_workspace(folder: Path, files: list[str]) -> bool:
    """Whether this folder's lockfile also covers folders below it: it declares workspaces."""
    if "pnpm-workspace.yaml" in files:
        return True
    try:
        path = folder / "package.json"
        if path.is_symlink() or path.stat().st_size > MAX_PACKAGE_JSON:
            return False
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return isinstance(doc, dict) and bool(doc.get("workspaces"))


def missing(repo_dir: Path, include: list[str], exclude: list[str]) -> list[str]:
    """Repo-relative folders ("." for the root) with a package.json that lists dependencies and no
    lockfile in it, and none in a workspace root above it (a workspace member uses the root's; a
    plain folder below a lockfile does not), in scope."""
    out: list[str] = []
    covered: set[str] = set()  # workspace roots with a lockfile, and every folder below one
    for top, dirs, files in os.walk(repo_dir):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        rel = Path(top).relative_to(repo_dir).as_posix()
        parent = Path(rel).parent.as_posix()
        if rel != "." and parent in covered:
            covered.add(rel)
            continue
        if LOCKFILES & set(files):
            if _is_workspace(Path(top), files):
                covered.add(rel)
            continue
        if "package.json" not in files:
            continue
        probe = "package.json" if rel == "." else f"{rel}/package.json"
        if path_in_scope(probe, include, exclude) and _has_dependencies(Path(top) / "package.json"):
            out.append(rel)
    return sorted(out)


def note(folders: list[str]) -> str:
    """The scanners-list line, or "" when every folder has a lockfile."""
    if not folders:
        return ""
    shown = ", ".join(folders[:MAX_LISTED])
    more = f" and {len(folders) - MAX_LISTED} more" if len(folders) > MAX_LISTED else ""
    return f"not checked: no lockfile in {shown}{more}"


def declared(folder: Path) -> list[dict[str, Any]]:
    """The packages a folder's package.json asks for, as written: dependencies and
    optionalDependencies, then devDependencies marked dev. [] when unreadable. Not capped here."""
    path = folder / "package.json"
    try:
        if path.is_symlink() or path.stat().st_size > MAX_PACKAGE_JSON:
            return []
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    if not isinstance(doc, dict):
        return []
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for key, dev in (
        ("dependencies", False),
        ("optionalDependencies", False),
        ("devDependencies", True),
    ):
        block = doc.get(key)
        if not isinstance(block, dict):
            continue
        for name, wanted in block.items():
            if name in seen or not isinstance(wanted, str):
                continue
            seen.add(name)
            out.append({"name": name, "wanted": wanted[:200], "dev": dev})
    return out


def not_read(repo_dir: Path, folders: list[str]) -> list[dict[str, Any]]:
    """What Inventory shows for the folders without a lockfile: up to 50 folders, each with up to
    100 of its packages and the true count."""
    out = []
    for rel in folders[:MAX_LISTED]:
        found = declared(repo_dir if rel == "." else repo_dir / rel)
        out.append({"folder": rel, "packages": found[:MAX_PACKAGES], "packages_total": len(found)})
    return out
