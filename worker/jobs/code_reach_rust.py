"""The Rust side of worker.jobs.code_reach, read as text: the crates a source file names (`use`,
`extern crate`, a path like `rsa::Key`), the name each crate of a Cargo.toml has in code (dashes
become underscores, a `package = ` rename counts) and, from Cargo.lock, which crates need which.
Uses: re, tomllib. Used by: worker.jobs.code_reach.
"""

import re
import tomllib
from pathlib import Path

# A crate is the first segment of a path: `rsa::Key` names the crate rsa, `openssl::rsa::Rsa`
# and `use openssl::{rsa::Rsa}` name openssl. `use` statements are read apart from the rest, so
# a segment inside a use's braces never counts as a path of its own.
_USE = re.compile(r"\b(?:pub(?:\([^)]*\))?\s+)?use\s+([^;]{1,4000});")
_CRATE = re.compile(r"\bextern\s+crate\s+([A-Za-z_][A-Za-z0-9_]*)")
_PATH = re.compile(r"(?<![\w:])(?<!:\s)([A-Za-z_][A-Za-z0-9_]*)\s*::")
_FIRST = re.compile(r"(?:::)?\s*([A-Za-z_][A-Za-z0-9_]*)")
_DEP_TABLES = ("dependencies", "dev-dependencies", "build-dependencies")


def _use_roots(tree: str) -> list[str]:
    """The first segment of each path a Rust `use` names: one for `use a::b::{c, d::e}`, one per
    top-level item for `use {a::b, c::d}`."""
    tree = tree.strip()
    if not tree.startswith("{"):
        first = _FIRST.match(tree)
        return [first.group(1)] if first else []
    out, depth, item = [], 0, ""
    for ch in tree[1:]:
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
        if (ch == "," and depth == 0) or depth < 0:
            out += _use_roots(item)
            item = ""
            if depth < 0:
                break
        else:
            item += ch
    return out


def names(text: str) -> set[str]:
    """The crate names one source file uses."""
    found = {m.group(1) for m in _CRATE.finditer(text)}
    for use in _USE.finditer(text):
        found |= set(_use_roots(use.group(1)))
    return found | {m.group(1) for m in _PATH.finditer(_USE.sub(";", text))}


def cargo_crates(text: str) -> dict[str, str]:
    """Each crate a Cargo.toml lists (lower case) to the name it has in code."""
    try:
        doc = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, RecursionError):
        return {}
    out: dict[str, str] = {}
    tables = [doc, doc.get("workspace") or {}, *(doc.get("target") or {}).values()]
    for table in tables:
        for key in _DEP_TABLES:
            deps = table.get(key) if isinstance(table, dict) else None
            for name, spec in (deps or {}).items() if isinstance(deps, dict) else ():
                real = spec.get("package", name) if isinstance(spec, dict) else name
                out[str(real).lower()] = str(name).replace("-", "_")
    return out


def lock_graph(path: Path, max_bytes: int) -> tuple[dict[str, set[str]], set[str]]:
    """From Cargo.lock: each crate to the crates that need it, and the packages that are the
    repo's own (no source: a workspace member or a path dependency). Empty when unreadable."""
    users: dict[str, set[str]] = {}
    own: set[str] = set()
    try:
        if path.stat().st_size > max_bytes:
            return users, own
        with path.open("rb") as fh:
            packages = tomllib.load(fh).get("package") or []
        for pkg in packages:
            parent = str(pkg["name"]).lower()
            if not pkg.get("source"):
                own.add(parent)
            for dep in pkg.get("dependencies") or []:
                users.setdefault(str(dep).split()[0].lower(), set()).add(parent)
    except (OSError, ValueError, AttributeError, TypeError, KeyError, RecursionError):
        return {}, set()
    return users, own
