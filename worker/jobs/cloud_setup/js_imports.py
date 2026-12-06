"""Finds the repo file a JavaScript or TypeScript import names: a relative path, the `@/` and
`~/` shorthands, the `paths` and `baseUrl` of the app's tsconfig.json, and a package of the same
repo (a workspace), found by the `name` in its package.json. Also says which modules a route file
takes its handler from when it has no code of its own and only passes one on. Text only: no
symlink is followed, nothing outside the repo is read, nothing is run.
Uses: json, os, posixpath, re, worker.jobs.repo_scan (caps, skipped folders).
Used by: worker.jobs.cloud_setup.crons, tests/test_fp_setup_crons.py.
"""

import json
import os
import posixpath
import re
from pathlib import Path
from typing import Any

from worker.jobs.repo_scan import MAX_FILE_BYTES, SKIP_DIRS

IMPORT_EXT = ("ts", "tsx", "js", "jsx", "mjs")
MAX_PACKAGES = 500
MAX_FOLDERS = 5000
MAX_DEPTH = 5  # folders below the repo root a package.json is looked for in
_JSON_NOISE = re.compile(r'"(?:\\.|[^"\\])*"|//[^\n]*|/\*.*?\*/', re.DOTALL)
_TRAILING_COMMA = re.compile(r",(\s*[}\]])")
_COMMENT = re.compile(r"/\*.*?\*/|(?<![:\"'])//[^\n]*", re.DOTALL)
_STRING = re.compile(r"\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`")
_OWN_CODE = re.compile(r"\bfunction\b|=>|\bclass\s|\basync\s")
_NAME = re.compile(r"[A-Za-z_$][\w$]*")
_IMPORT = re.compile(r"\bimport\s+(?:type\s+)?([^\"';]+?)\s+from\s*[\"']([^\"']+)[\"']")
_REQUIRE = re.compile(r"\b(?:const|let|var)\s+([^=;]+?)\s*=\s*require\(\s*[\"']([^\"']+)[\"']\s*\)")
_ALIAS = re.compile(r"[\w$]+\s+as\s+")
_EXPORT_FROM = re.compile(
    r"\bexport\s+(?:\*(?:\s+as\s+[\w$]+)?|\{[^}]*\})\s*from\s*[\"']([^\"']+)[\"']"
)
_EXPORT_LIST = re.compile(r"\bexport\s*\{([^}]*)\}(?!\s*from)")
_EXPORTED = re.compile(
    r"\bexport\s+(?:default\s+|(?:const|let|var)\s+[\w$]+\s*(?::[^=;]+)?=\s*)([^;\n]+)"
    r"|\b(?:module\.)?exports(?:\.[\w$]+)?\s*=\s*([^;\n]+)"
)
# A name that is passed on, not called: `handler` in `wrap(handler)`, not `wrap`.
_PASSED_ON = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*)(?!\s*\(|[\w$])")


def safe_read(root: Path, rel: str) -> str | None:
    """A file inside the repo as text; None for a missing one, a symlink (itself or in its path),
    a path that leaves the repo, or a file over the cap."""
    parts = posixpath.normpath(rel).split("/")
    if rel.startswith("/") or ".." in parts or parts == ["."]:
        return None
    here = root
    for part in parts:
        here = here / part
        if here.is_symlink():
            return None
    try:
        if not here.is_file() or here.stat().st_size > MAX_FILE_BYTES:
            return None
        here.resolve().relative_to(root.resolve())
        return here.read_text(encoding="utf-8", errors="replace")
    except (OSError, ValueError):
        return None


def _join(base: str, rel: str) -> str:
    return posixpath.normpath(posixpath.join(base, rel))


def loose_json(text: str) -> dict[str, Any]:
    """A JSON file that may hold comments and trailing commas (tsconfig.json); {} when it can't
    be read as an object."""
    plain = _JSON_NOISE.sub(lambda m: m[0] if m[0].startswith('"') else "", text)
    for attempt in (plain, _TRAILING_COMMA.sub(r"\1", plain)):
        try:
            doc = json.loads(attempt)
        except ValueError:
            continue
        return doc if isinstance(doc, dict) else {}
    return {}


def _workspace(root: Path) -> dict[str, tuple[str, dict[str, Any]]]:
    """The repo's own packages: name to (folder, its package.json). Capped; hidden folders and
    installed packages are not looked in."""
    out: dict[str, tuple[str, dict[str, Any]]] = {}
    seen = 0
    for folder, dirs, names in os.walk(root, followlinks=False):
        rel = Path(folder).relative_to(root).as_posix()
        depth = 0 if rel == "." else rel.count("/") + 1
        keep = depth < MAX_DEPTH
        dirs[:] = sorted(d for d in dirs if keep and d not in SKIP_DIRS and not d.startswith("."))
        seen += 1
        if seen > MAX_FOLDERS or len(out) >= MAX_PACKAGES:
            break
        if "package.json" not in names:
            continue
        text = safe_read(root, _join(rel, "package.json"))
        try:
            doc = json.loads(text) if text is not None else None
        except ValueError:
            continue
        if isinstance(doc, dict) and isinstance(doc.get("name"), str) and doc["name"]:
            out.setdefault(doc["name"], (rel, doc))
    return out


def _strings(value: Any, depth: int = 0) -> list[str]:
    """The file paths in one `exports` entry: a string, or a map of conditions to them."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict) and depth < 4:
        return [s for v in value.values() for s in _strings(v, depth + 1)]
    return []


def _exported(manifest: dict[str, Any], sub: str) -> list[str]:
    """Where a package.json says `<package>/<sub>` lives ("" is the package itself)."""
    exports = manifest.get("exports")
    key = f"./{sub}" if sub else "."
    out: list[str] = []
    if isinstance(exports, str) and not sub:
        out.append(exports)
    elif isinstance(exports, dict):
        out += _strings(exports.get(key))
        for pattern, value in exports.items():
            prefix, star, suffix = str(pattern).partition("*")
            long_enough = len(key) >= len(prefix) + len(suffix)
            if star and long_enough and key.startswith(prefix) and key.endswith(suffix):
                middle = key[len(prefix) : len(key) - len(suffix)]
                out += [s.replace("*", middle) for s in _strings(value)]
    if not sub:
        out += [
            manifest[k] for k in ("source", "module", "main") if isinstance(manifest.get(k), str)
        ]
    return out


class Repo:
    """One app folder's lookups (its tsconfig and the repo's packages), each read once."""

    def __init__(self, root: Path, base: str) -> None:
        self.root, self.base = root, base
        self._packages: dict[str, tuple[str, dict[str, Any]]] | None = None
        self._aliases: tuple[str | None, list[tuple[str, bool, str, list[str]]]] | None = None

    def packages(self) -> dict[str, tuple[str, dict[str, Any]]]:
        if self._packages is None:
            self._packages = _workspace(self.root)
        return self._packages

    def aliases(self) -> tuple[str | None, list[tuple[str, bool, str, list[str]]]]:
        """(baseUrl as a repo folder or None, the `paths` rules) of the app's tsconfig.json or
        jsconfig.json. A config it extends is not read."""
        if self._aliases is None:
            base_url: str | None = None
            rules: list[tuple[str, bool, str, list[str]]] = []
            for name in ("tsconfig.json", "jsconfig.json"):
                text = safe_read(self.root, _join(self.base, name))
                if text is None:
                    continue
                options = loose_json(text).get("compilerOptions")
                options = options if isinstance(options, dict) else {}
                raw = options.get("baseUrl")
                base_url = _join(self.base, raw) if isinstance(raw, str) else None
                paths = options.get("paths")
                for pattern, targets in paths.items() if isinstance(paths, dict) else []:
                    prefix, star, suffix = str(pattern).partition("*")
                    found = [t for t in targets if isinstance(t, str)]
                    rules.append((prefix, bool(star), suffix, found))
                break
            self._aliases = (base_url, rules)
        return self._aliases

    def _in_package(self, spec: str) -> list[str]:
        parts = spec.split("/")
        n = 2 if spec.startswith("@") else 1
        name, sub = "/".join(parts[:n]), "/".join(parts[n:])
        if len(parts) < n or name not in self.packages():
            return []
        folder, manifest = self.packages()[name]
        out = [_join(folder, s) for s in _exported(manifest, sub)]
        if sub:
            return [*out, _join(folder, sub), _join(folder, f"src/{sub}")]
        return [*out, _join(folder, "index"), _join(folder, "src/index")]

    def _stems(self, importer: str, spec: str) -> list[str]:
        if spec.startswith("."):
            return [_join(posixpath.dirname(importer), spec)]
        out: list[str] = []
        base_url, rules = self.aliases()
        at = base_url or self.base
        for prefix, star, suffix, targets in rules:
            fits = len(spec) >= len(prefix) + len(suffix)
            if star and not (fits and spec.startswith(prefix) and spec.endswith(suffix)):
                continue
            if not star and spec != prefix:
                continue
            middle = spec[len(prefix) : len(spec) - len(suffix)] if star else ""
            for target in targets:
                filled = target.replace("*", middle)
                out.append(_join(at, filled))
                out += [] if filled.startswith(".") else self._in_package(filled)
        if spec.startswith(("@/", "~/")):
            rest = spec[2:]
            out += [_join(self.base, rest), _join(self.base, f"src/{rest}")]
            out += [_join(".", rest), _join(".", f"src/{rest}")]
        if base_url is not None:
            out.append(_join(base_url, spec))
        return [*out, *self._in_package(spec)]

    def candidates(self, importer: str, spec: str) -> list[str]:
        """Where the module `spec`, imported by the repo file `importer`, may live."""
        out: list[str] = []
        for stem in dict.fromkeys(self._stems(importer, spec)):
            out.append(stem)
            if stem.endswith(".js"):  # TypeScript's `import "./x.js"` names x.ts
                out += [f"{stem[:-3]}.{e}" for e in ("ts", "tsx")]
            out += [f"{stem}.{e}" for e in IMPORT_EXT]
            out += [f"{stem}/index.{e}" for e in IMPORT_EXT]
        return out

    def resolve(self, importer: str, spec: str) -> tuple[str, str] | None:
        """(the repo file, its text) for an import; None when it isn't a file of the repo that
        could be read."""
        for cand in self.candidates(importer, spec):
            body = safe_read(self.root, cand) if cand != importer else None
            if body is not None:
                return cand, body
        return None


def handler_specs(text: str) -> list[str]:
    """The modules a route file takes its handler from, when it defines no function of its own
    and only passes one on: `export { GET } from "x"`, `export default handler`,
    `export const GET = wrap(handler)` with handler imported. [] for a file with its own code."""
    code = _COMMENT.sub("", text)
    if _OWN_CODE.search(_STRING.sub('""', code)):
        return []
    source: dict[str, str] = {}
    for clause, spec in [*_IMPORT.findall(code), *_REQUIRE.findall(code)]:
        for name in _NAME.findall(_ALIAS.sub("", clause)):
            source[name] = spec
    names: list[str] = []
    for first, second in _EXPORTED.findall(code):
        names += _PASSED_ON.findall(_STRING.sub('""', first or second))
    for inner in _EXPORT_LIST.findall(code):
        names += [part.split()[0] for part in inner.split(",") if part.split()]
    specs = [*_EXPORT_FROM.findall(code), *(source[n] for n in names if n in source)]
    return list(dict.fromkeys(specs))
