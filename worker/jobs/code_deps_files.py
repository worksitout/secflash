"""What the repo's own files say about a package OSV-Scanner reported, read as text: is it the
project itself (its own crate, module or package, which a lockfile lists beside the real
dependencies and which must never be matched against advisories), and does a requirements file
really pin the version reported (OSV-Scanner fills in versions of packages a requirements file
doesn't name; a version no file states is a guess). Unreadable or unknown means "not ours" and
"stated": nothing is dropped on a guess.
Uses: json, re, tomllib, pathlib. Used by: worker.jobs.code_deps, tests.
"""

import json
import re
import tomllib
from pathlib import Path
from typing import Any

MAX_BYTES = 30_000_000
MAX_INCLUDES = 20
_GO_MODULE = re.compile(r"(?m)^\s*module\s+\"?([^\s\"]+)")
_REQ_LINE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*([^;#]*)")
_REQ_PIN = re.compile(r"(?:^|,)\s*===?\s*([^\s,;]+)")
_REQ_INCLUDE = re.compile(r"^\s*(?:-r|--requirement|-c|--constraint)[\s=]+(\S+)")


def _read(path: Path) -> str | None:
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_BYTES:
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _toml(path: Path) -> dict[str, Any]:
    text = _read(path)
    try:
        return tomllib.loads(text) if text else {}
    except (tomllib.TOMLDecodeError, RecursionError):
        return {}


def norm(ecosystem: str, name: str) -> str:
    low = name.strip().lower()
    return re.sub(r"[-_.]+", "-", low) if ecosystem == "PyPI" else low


def _names(entries: Any, own: Any) -> set[str]:
    rows = entries if isinstance(entries, list) else []
    return {str(e["name"]) for e in rows if isinstance(e, dict) and e.get("name") and own(e)}


def _local_source(entry: dict[str, Any]) -> bool:
    source = entry.get("source")
    return isinstance(source, dict) and bool({"editable", "virtual", "directory"} & set(source))


def own_packages(root: str, lockfile: str, ecosystem: str) -> set[str]:
    """The names (normalised) the project gives itself in the files beside this lockfile."""
    folder = Path(root) / Path(lockfile).parent
    base = Path(lockfile).name
    out: set[str] = set()
    if ecosystem == "crates.io":
        # Cargo.lock lists the workspace's own crates with no `source`.
        out = _names(_toml(folder / "Cargo.lock").get("package"), lambda e: "source" not in e)
        package = _toml(folder / "Cargo.toml").get("package")
        if isinstance(package, dict) and package.get("name"):
            out.add(str(package["name"]))
    elif ecosystem == "Go":
        found = _GO_MODULE.search(_read(folder / "go.mod") or "")
        out = {found[1]} if found else set()
    elif ecosystem == "npm":
        for name in ("package.json", "package-lock.json"):
            try:
                doc = json.loads(_read(folder / name) or "{}")
            except (ValueError, RecursionError):
                continue
            if not isinstance(doc, dict):
                continue
            if doc.get("name"):
                out.add(str(doc["name"]))
            packages = doc.get("packages")
            for key, entry in packages.items() if isinstance(packages, dict) else ():
                # Workspace members sit outside node_modules in package-lock.json.
                if "node_modules/" not in key and isinstance(entry, dict) and entry.get("name"):
                    out.add(str(entry["name"]))
    elif ecosystem == "PyPI":
        doc = _toml(folder / "pyproject.toml")
        for table in (doc.get("project"), (doc.get("tool") or {}).get("poetry")):
            if isinstance(table, dict) and table.get("name"):
                out.add(str(table["name"]))
        if base == "uv.lock":
            out |= _names(_toml(folder / base).get("package"), _local_source)
    return {norm(ecosystem, n) for n in out}


def _same_version(a: str, b: str) -> bool:
    def trim(v: str) -> str:
        return re.sub(r"(\.0)+$", "", v.strip().lower().removeprefix("v"))

    return trim(a) == trim(b)


def stated(root: str, lockfile: str, ecosystem: str, name: str, version: str) -> bool:
    """False only when the lockfile is a requirements file we could read and neither it nor a
    file it includes (-r, -c) pins this package to this version."""
    if ecosystem != "PyPI" or not lockfile.lower().endswith(".txt"):
        return True
    want = norm(ecosystem, name)
    todo = [Path(root) / lockfile]
    seen: set[Path] = set()
    while todo and len(seen) < MAX_INCLUDES:
        path = todo.pop()
        if path in seen:
            continue
        seen.add(path)
        text = _read(path)
        if text is None:
            return True  # a file we can't read may be the one that states it
        for line in text.splitlines():
            include = _REQ_INCLUDE.match(line)
            if include:
                todo.append(path.parent / include[1])
                continue
            found = _REQ_LINE.match(line)
            if not found or norm(ecosystem, found[1]) != want:
                continue
            pin = _REQ_PIN.search(found[2])
            if pin and _same_version(pin[1], version):
                return True
    return False


def advisory_packages(vulns: list[dict[str, Any]], module: str) -> list[str]:
    """The import paths the advisories of a Go module name as affected (OSV's
    ecosystem_specific.imports). Empty when any advisory names none: then the whole module
    counts."""
    out: set[str] = set()
    for v in vulns:
        paths = {
            str(imp["path"])
            for a in v.get("affected") or []
            if isinstance(a, dict) and (a.get("package") or {}).get("name") == module
            for imp in (a.get("ecosystem_specific") or {}).get("imports") or []
            if isinstance(imp, dict) and imp.get("path")
        }
        if not paths:
            return []
        out |= paths
    return sorted(out)
