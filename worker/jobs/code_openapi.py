"""The code scan's API description reader: finds the OpenAPI or Swagger files a repo keeps
(openapi.json, swagger.yaml, api/openapi.yml and the like) and keeps the method and path of each
operation they list, for the Routes tab of Inventory. Files are read as text, never run, and
nothing in them is fetched ($ref to another file or an address is left alone). Symlinks, big files
and folders of installed packages are skipped, and the app's repo scope applies.
Uses: json, worker.jobs.yaml_load, worker.jobs.repo_scan (the shared file rules), core.repo_scope.
Used by: worker.jobs.code_route_map, tests.
"""

import json
import os
from pathlib import Path
from typing import Any

import yaml

from core.repo_scope import path_in_scope
from worker.jobs.repo_scan import MAX_FILE_BYTES, SKIP_DIRS, storable
from worker.jobs.yaml_load import safe_load

MAX_FILES = 10  # API description files read per repo
MAX_OPERATIONS = 2000
METHODS = ("get", "post", "put", "patch", "delete", "head", "options", "trace")
NAMES = ("openapi", "swagger")
ENDINGS = (".json", ".yaml", ".yml")


def wanted(rel: str) -> bool:
    """A file whose name says it is an API description: openapi.json, api.swagger.yaml."""
    name = rel.rsplit("/", 1)[-1].lower()
    return name.endswith(ENDINGS) and any(n in name for n in NAMES)


def operations(doc: Any) -> list[tuple[str, str]] | None:
    """(METHOD, path) of every operation an OpenAPI 3 or Swagger 2 document lists; None when it
    isn't one. A server's base path (Swagger's basePath) is put in front of each path."""
    if not isinstance(doc, dict) or not ("openapi" in doc or "swagger" in doc):
        return None
    paths = doc.get("paths")
    if not isinstance(paths, dict):
        return []
    base = doc.get("basePath") if isinstance(doc.get("basePath"), str) else ""
    base = base.rstrip("/") if base and base != "/" else ""
    out: list[tuple[str, str]] = []
    for path, item in paths.items():
        if not isinstance(path, str) or not path.startswith("/") or not isinstance(item, dict):
            continue
        for method in METHODS:
            if isinstance(item.get(method), dict):
                out.append((method.upper(), base + path))
    return out


def _parse(path: Path) -> Any:
    with path.open("rb") as fh:
        raw = fh.read(MAX_FILE_BYTES + 1)
    if len(raw) > MAX_FILE_BYTES:
        return None
    text = raw.decode("utf-8", "replace")
    if path.suffix.lower() == ".json":
        return json.loads(text)
    return safe_load(text)


def read(root: Path, include: list[str], exclude: list[str]) -> dict[str, Any] | None:
    """{"files": [repo paths], "operations": [{"method", "path"}], "capped"}; None when the repo
    keeps no API description."""
    files: list[str] = []
    found: set[tuple[str, str]] = set()
    capped = False
    for folder, dirs, names in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(names):
            path = Path(folder) / name
            rel = path.relative_to(root).as_posix()
            if not (storable(rel) and wanted(rel)) or not path_in_scope(rel, include, exclude):
                continue
            if path.is_symlink() or not path.is_file():
                continue
            if len(files) >= MAX_FILES:
                capped = True
                continue
            try:
                ops = operations(_parse(path))
            except (OSError, ValueError, yaml.YAMLError, RecursionError):
                continue
            if ops is None:
                continue  # a file named like one that isn't an API description
            files.append(rel)
            for op in ops:
                if len(found) >= MAX_OPERATIONS:
                    capped = True
                    break
                found.add(op)
    if not files:
        return None
    return {
        "files": files,
        "operations": [{"method": m, "path": p} for m, p in sorted(found, key=lambda o: o[::-1])],
        "capped": capped,
    }
