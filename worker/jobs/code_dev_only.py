"""Which packages of a repo are development only, read from its lockfiles and manifests: npm
(the lockfile's dev flag), Composer (packages-dev), Pipenv (develop), Poetry and uv (dev groups),
Bundler (Gemfile groups development and test), Mix (only: :dev or :test), and yarn and pnpm
(code_dev_only_js). A package a normal dependency also reaches is not dev only; what can't be
told counts as shipped.
Uses: tomllib, code_licenses (npm), code_dev_only_js, threats.inventory (names).
Used by: worker.jobs.code_scan and worker.jobs.change_review.steps (the SBOM's dev marks).
"""

import json
import os
import re
import tomllib
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

import yaml

from worker.jobs import code_dev_only_js
from worker.jobs.code_dev_only_js import Split, split
from worker.jobs.code_licenses import MAX_LOCK_BYTES, npm_dev_packages
from worker.jobs.threats.inventory import from_purl, norm_name

Key = tuple[str, str, str]  # (OSV ecosystem, normalised name, version)
SKIP_DIRS = (".git", "node_modules", "vendor", "deps", "_build", ".venv")
DEV_GROUPS = {"development", "test", "dev"}  # Bundler and Mix groups that never ship
MAX_TOML_BYTES = 10_000_000  # poetry.lock, uv.lock, pyproject.toml


def key_of(ecosystem: str, name: str, version: str) -> Key:
    return (ecosystem, norm_name(ecosystem, name), version)


def key_of_purl(purl: str) -> Key | None:
    """The key of an SBOM component, or None for a purl we don't follow."""
    parsed = from_purl(purl)
    return key_of(*parsed) if parsed else None


def _json(path: Path) -> dict[str, Any]:
    doc = json.loads(path.read_text(encoding="utf-8"))
    return doc if isinstance(doc, dict) else {}


def _toml(path: Path) -> dict[str, Any]:
    # tomllib is pure Python (about a second per MB, six times the size in memory), in the
    # worker's own process: past the cap the file says nothing, like one that can't be read.
    if path.stat().st_size > MAX_TOML_BYTES:
        raise ValueError(f"{path.name} is too big to read")
    with path.open("rb") as fh:
        return tomllib.load(fh)


# --- formats that say it outright ----------------------------------------------------------


def _composer(path: Path) -> Split:
    doc = _json(path)

    def listed(part: str) -> set[tuple[str, str]]:
        return {(str(p["name"]), str(p.get("version") or "")) for p in doc.get(part) or []}

    return listed("packages-dev"), listed("packages")


def _pipfile(path: Path) -> Split:
    doc = _json(path)

    def listed(part: str) -> set[tuple[str, str]]:
        entries = doc.get(part) or {}
        return {(n, str(e.get("version") or "").removeprefix("==")) for n, e in entries.items()}

    return listed("develop"), listed("default")


# --- Python: Poetry and uv ---------------------------------------------------------------------

_REQ_NAME = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")


def _py(name: str) -> str:
    return norm_name("PyPI", name)


def _req_names(reqs: Any) -> list[str]:
    """Package names of a list of requirement strings ("requests>=2", "uvicorn[standard]")."""
    found = [_REQ_NAME.match(r) for r in reqs or [] if isinstance(r, str)]
    return [_py(m.group(1)) for m in found if m]


def _poetry(path: Path) -> Split:
    packages = _toml(path).get("package") or []
    nodes = {_py(p["name"]): (str(p["name"]), str(p.get("version") or "")) for p in packages}
    if any("category" in p for p in packages):  # Poetry before 1.5 says it per package
        dev = {nodes[_py(p["name"])] for p in packages if p.get("category") == "dev"}
        return dev, set(nodes.values()) - dev
    if any("groups" in p for p in packages):  # Poetry 2 lists the groups per package
        dev = {nodes[_py(p["name"])] for p in packages if "main" not in (p.get("groups") or [])}
        return dev, set(nodes.values()) - dev
    # Between the two the lockfile is silent: walk it from the groups pyproject.toml declares.
    edges = {_py(p["name"]): [_py(d) for d in p.get("dependencies") or {}] for p in packages}
    project = _toml(path.with_name("pyproject.toml"))
    poetry = (project.get("tool") or {}).get("poetry") or {}
    prod = [_py(n) for n in poetry.get("dependencies") or {}]
    prod += _req_names((project.get("project") or {}).get("dependencies"))
    for extra in ((project.get("project") or {}).get("optional-dependencies") or {}).values():
        prod += _req_names(extra)
    dev_roots = [_py(n) for n in poetry.get("dev-dependencies") or {}]
    for group in (poetry.get("group") or {}).values():
        dev_roots += [_py(n) for n in group.get("dependencies") or {}]
    return split(nodes, edges, prod, dev_roots)


def _uv(path: Path) -> Split:
    packages = _toml(path).get("package") or []
    by_name: dict[str, list[str]] = {}
    nodes: dict[str, tuple[str, str]] = {}
    for p in packages:
        node = f"{_py(p['name'])}@{p.get('version') or ''}"
        nodes[node] = (str(p["name"]), str(p.get("version") or ""))
        by_name.setdefault(_py(p["name"]), []).append(node)

    def ids(deps: Any) -> list[str]:
        out: list[str] = []
        for d in deps or []:
            name = _py(str(d.get("name") or ""))
            wanted = f"{name}@{d['version']}" if d.get("version") else ""
            out += [wanted] if wanted in nodes else by_name.get(name, [])
        return out

    def extras(p: dict[str, Any]) -> list[str]:
        return [i for deps in (p.get("optional-dependencies") or {}).values() for i in ids(deps)]

    edges: dict[str, list[str]] = {}
    prod: list[str] = []
    dev: list[str] = []
    for p in packages:
        node = f"{_py(p['name'])}@{p.get('version') or ''}"
        edges[node] = ids(p.get("dependencies")) + extras(p)
        source = p.get("source") or {}
        if "editable" in source or "virtual" in source:  # the project itself, or a member of it
            prod += edges[node]
            for group in (p.get("dev-dependencies") or {}).values():
                dev += ids(group)
            nodes.pop(node)  # not a package it depends on
    return split(nodes, edges, prod, dev)


# --- Ruby: Gemfile and Gemfile.lock -------------------------------------------------------------

_GEM_SPEC = re.compile(r"^ {4}(\S+) \(([^)]+)\)")
_GEM_DEP = re.compile(r"^ {6}(\S+)")
_GEM = re.compile(r"""^gem\s*\(?\s*['"]([^'"]+)['"](.*)$""")
_GEMSPEC = re.compile(r"^\s*gemspec\b", re.MULTILINE)  # "take the dependencies from my .gemspec"
_GROUP_BLOCK = re.compile(r"^group\b(.*?)\bdo\b")
_OPENS_BLOCK = re.compile(r"\bdo\b(\s*\|[^|]*\|)?$|^(if|unless|case|begin)\b")
_INLINE_GROUPS = re.compile(r"""\bgroups?(?::|\s*=>)\s*(\[[^\]]*\]|:\w+|['"]\w+['"])""")
_ATOM = re.compile(r"""[:'"](\w+)""")


def gemfile_groups(text: str) -> dict[str, set[str]] | None:
    """Each gem a Gemfile names, with the groups it is in (none: the default group). None when
    the blocks don't add up, so nothing is said about a file we could not follow."""
    out: dict[str, set[str]] = {}
    open_blocks: list[set[str]] = []
    for raw in text.splitlines():
        line = raw.split(" #")[0].strip()
        if line.startswith("#"):
            continue
        block = _GROUP_BLOCK.match(line)
        gem = _GEM.match(line)
        if block:
            open_blocks.append(set(_ATOM.findall(block.group(1))))
        elif gem:
            groups = set().union(*open_blocks) if open_blocks else set()
            for inline in _INLINE_GROUPS.findall(gem.group(2)):
                groups |= set(_ATOM.findall(inline))
            # Named twice: in the default group once is enough to ship.
            out[gem.group(1)] = groups if gem.group(1) not in out else out[gem.group(1)] & groups
        elif _OPENS_BLOCK.search(line):
            open_blocks.append(set())
        elif line == "end":
            if not open_blocks:
                return None
            open_blocks.pop()
    return None if open_blocks else out


def _bundler(path: Path) -> Split:
    nodes: dict[str, tuple[str, str]] = {}
    edges: dict[str, list[str]] = {}
    local: list[str] = []  # the specs of the PATH sections: gems whose code is in the repo
    current = section = ""
    for line in path.read_text(encoding="utf-8").splitlines():
        spec = _GEM_SPEC.match(line)
        dep = _GEM_DEP.match(line)
        if line[:1].strip():  # a section's name starts its line: PATH, GEM, GIT, DEPENDENCIES
            section, current = line.strip(), ""
        elif spec:
            current = spec.group(1)
            # "1.16.0-x86_64-linux" is 1.16.0 built for one platform.
            nodes.setdefault(current, (current, spec.group(2).split("-")[0]))
            edges.setdefault(current, [])
            if section == "PATH":
                local.append(current)
        elif dep and current:
            edges[current].append(dep.group(1))
    gemfile = path.with_name(path.name.removesuffix(".lock"))
    text = gemfile.read_text(encoding="utf-8") if gemfile.is_file() else None
    groups = gemfile_groups(text) if text is not None else None
    if text is None or groups is None:
        return set(), set(nodes.values())
    dev = [gem for gem, named in groups.items() if named and named <= DEV_GROUPS]
    prod = [gem for gem in groups if gem not in dev]
    if _GEMSPEC.search(text):
        # A gem project: the Gemfile hands the gem's own runtime dependencies to its gemspec,
        # and the lock lists them under the gem in PATH. Without that there is no telling.
        if not local:
            return set(), set(nodes.values())
        prod += local
    return split(nodes, edges, prod, dev)


# --- Elixir: mix.exs and mix.lock ---------------------------------------------------------------

_MIX_LOCK = re.compile(r'^\s*"([^"]+)":\s*\{:hex,\s*:"?([\w.]+)"?,\s*"([^"]+)"(.*)$')
_MIX_DEP = re.compile(r"\{:(\w+),")
_MIX_ONLY = re.compile(r"\bonly:\s*(\[[^\]]*\]|:\w+)")


def mix_roots(text: str) -> tuple[list[str], list[str]]:
    """(normal, dev-only) dependencies a mix.exs names: `only: :dev`, `:test` or both is dev."""
    prod: list[str] = []
    dev: list[str] = []
    for m in _MIX_DEP.finditer(text):
        depth, end = 1, m.end()
        while end < len(text) and depth:  # to the brace that closes this tuple
            depth += {"{": 1, "}": -1}.get(text[end], 0)
            end += 1
        only = _MIX_ONLY.search(text[m.end() : end])
        envs = set(_ATOM.findall(only.group(1))) if only else set()
        (dev if envs and envs <= DEV_GROUPS else prod).append(m.group(1))
    return prod, dev


def _mix(path: Path) -> Split:
    nodes: dict[str, tuple[str, str]] = {}
    alias: dict[str, tuple[str, str]] = {}  # the same package under its registry name
    edges: dict[str, list[str]] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        m = _MIX_LOCK.match(line)
        if m:
            key, hex_name, version, rest = m.groups()
            nodes[key] = (key, version)
            alias[key] = (hex_name, version)
            edges[key] = _MIX_DEP.findall(rest)
    prod: list[str] = []
    dev: list[str] = []
    for top, dirs, files in os.walk(path.parent):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        if "mix.exs" in files:  # the project's own, and each app of an umbrella project
            found = mix_roots((Path(top) / "mix.exs").read_text(encoding="utf-8"))
            prod += found[0]
            dev += found[1]
    dev_only, shipped = split(nodes, edges, prod, dev)
    names = {v: k for k, v in nodes.items()}
    return (
        dev_only | {alias[names[p]] for p in dev_only},
        shipped | {alias[names[p]] for p in shipped},
    )


# --- the walk ---------------------------------------------------------------------------------

READERS: dict[str, tuple[str, Callable[[Path], Split]]] = {
    "composer.lock": ("Packagist", _composer),
    "Pipfile.lock": ("PyPI", _pipfile),
    "poetry.lock": ("PyPI", _poetry),
    "uv.lock": ("PyPI", _uv),
    "Gemfile.lock": ("RubyGems", _bundler),
    "gems.locked": ("RubyGems", _bundler),
    "mix.lock": ("Hex", _mix),
    "yarn.lock": ("npm", code_dev_only_js.yarn),
    "pnpm-lock.yaml": ("npm", code_dev_only_js.pnpm),
}
_UNREADABLE = (OSError, ValueError, KeyError, TypeError, AttributeError, yaml.YAMLError)


def _keys(ecosystem: str, found: Iterable[tuple[str, str]]) -> set[Key]:
    return {key_of(ecosystem, name, version) for name, version in found}


def dev_packages(repo_dir: Path) -> set[Key]:
    """The packages every lockfile of the repo that names them calls development only. A
    lockfile that can't be read says nothing."""
    dev = _keys("npm", npm_dev_packages(repo_dir))
    shipped: set[Key] = set()
    for top, dirs, files in os.walk(repo_dir):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(files):
            path = Path(top) / name
            if name not in READERS or path.is_symlink():
                continue
            if path.stat().st_size > MAX_LOCK_BYTES:
                continue
            ecosystem, reader = READERS[name]
            try:
                found = reader(path)
            except _UNREADABLE:
                continue
            dev |= _keys(ecosystem, found[0])
            shipped |= _keys(ecosystem, found[1])
    return dev - shipped
