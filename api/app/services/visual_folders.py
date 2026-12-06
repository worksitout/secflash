"""Code by folder, for the Visuals page: what sits inside one folder of the app's code (the top of
the repo by default), as blocks: each folder in it, each file in it with open issues, and the
rest of its files in one block. Counts are of open issues that name a file (evidence.file). A
block's size is the number of source files the newest code scan read there
(patterns.folders, two levels down, worker.jobs.code_patterns.files.folder_counts); deeper down,
or for a scan from before those counts were kept, it is the number of open issues.

folder_level() is pure; app_folder_level() reads the database.
Uses: app.models, app.services (visuals, check_results). Used by: app.routes.visuals.
"""

from collections.abc import Iterable
from typing import Any

from sqlalchemy.orm import Session

from app.models import App
from app.services.check_results import latest_result
from app.services.visuals import CODE_SCAN, SEVERITY_RANK, IssueRow, code_facts, open_rows

BLOCK_IDS = 200  # issue ids listed per block at most (the issues list takes 200); counts stay whole

Item = tuple[int, str, str]  # finding id, severity, file


def _block(path: str, name: str, kind: str, items: list[Item], files: int | None) -> dict[str, Any]:
    items = sorted(items, key=lambda i: (-SEVERITY_RANK[i[1]], i[0]))
    out: dict[str, Any] = {"path": path, "name": name, "kind": kind, "files": files}
    out["issues"] = len(items)
    for sev in SEVERITY_RANK:
        out[sev] = sum(1 for _, s, _ in items if s == sev)
    out["finding_ids"] = [i for i, _, _ in items[:BLOCK_IDS]]
    return out


def _level_counts(counts: dict[str, int] | None, path: str) -> dict[str, int] | None:
    """The stored file counts of the folders right inside `path`, and of its own files under
    the key "*", or None when none were stored that deep."""
    if not counts:
        return None
    if path == "":
        out = {k: v for k, v in counts.items() if "/" not in k}
        if "/" in counts:
            out["*"] = counts["/"]
        return out
    if "/" in path or path not in counts:
        return None
    prefix = f"{path}/"
    return {k[len(prefix) :]: v for k, v in counts.items() if k.startswith(prefix)}


def folder_level(
    rows: Iterable[IssueRow], counts: dict[str, int] | None, path: str = ""
) -> dict[str, Any]:
    """The blocks inside `path` ("" is the top of the repo), the largest first."""
    path = path.strip("/")
    prefix = f"{path}/" if path else ""
    folders: dict[str, list[Item]] = {}
    files: dict[str, list[Item]] = {}
    for row in rows:
        file = row.evidence.get("file") if isinstance(row.evidence, dict) else None
        if not isinstance(file, str) or row.severity not in SEVERITY_RANK:
            continue
        file = file.strip("/")
        if not file or not file.startswith(prefix):
            continue
        head, _, rest = file[len(prefix) :].partition("/")
        target = folders if rest else files
        target.setdefault(head, []).append((row.id, row.severity, file))
    known = _level_counts(counts, path)
    blocks = []
    for name in sorted(set(folders) | {k for k in known or {} if k != "*"}):
        items = folders.get(name, [])
        # A folder the stored counts left out (they keep the fullest) still holds its files.
        seen = len({f for _, _, f in items})
        size = max(known.get(name, 0), seen) if known is not None else None
        blocks.append(_block(prefix + name, f"{name}/", "folder", items, size))
    for name, items in sorted(files.items()):
        blocks.append(_block(prefix + name, name, "file", items, 1 if known is not None else None))
    if known is not None:
        others = known.get("*", 0) - len(files)
        if others > 0:
            here = f"{path}/*" if path else "/"
            name = f"{others} other file{'s' if others != 1 else ''}"
            blocks.append(_block(here, name, "rest", [], others))
    blocks.sort(key=lambda b: (-(b["files"] if b["files"] is not None else b["issues"]), b["path"]))
    return {
        "path": path,
        "size_by": "files" if known is not None else "issues",
        "total": sum(b["issues"] for b in blocks),
        "blocks": blocks,
    }


def stored_counts(db: Session, app: App) -> dict[str, int] | None:
    """The newest code scan's files read per folder, or None for a scan from before they were
    kept (or no scan)."""
    newest = latest_result(db, app.id, CODE_SCAN)
    patterns = (newest.data or {}).get("patterns") if newest else None
    folders = patterns.get("folders") if isinstance(patterns, dict) else None
    if not isinstance(folders, dict):
        return None
    return {str(k): int(v) for k, v in folders.items() if isinstance(v, int)}


def app_folder_level(db: Session, app: App, path: str = "") -> dict[str, Any]:
    rows = open_rows(db, app.id, code_only=False)
    return {**code_facts(db, app), **folder_level(rows, stored_counts(db, app), path)}
