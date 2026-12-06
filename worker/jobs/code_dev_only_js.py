"""Development-only packages of yarn and pnpm lockfiles. Neither says it per package (pnpm did
until lockfile 9), so the lockfile's own dependency graph is walked from what each workspace's
package.json lists under dependencies (shipped) and under devDependencies (dev): a package only
the second walk reaches is dev only. Also the walk itself (split), which the other formats share.
Uses: json, worker.jobs.yaml_load. Used by: worker.jobs.code_dev_only.
"""

import json
import os
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from worker.jobs import yaml_load

Package = tuple[str, str]  # (name, version)
Split = tuple[set[Package], set[Package]]  # (development only, everything else)
LOCKS = ("yarn.lock", "pnpm-lock.yaml", "package-lock.json", "npm-shrinkwrap.json")
MAX_MANIFEST_BYTES = 2_000_000
# YAML is read in the worker's own process, with no time limit, and takes about 35 times the
# file's size in memory even with the C loader. The biggest real lockfiles are a few MB.
MAX_PNPM_BYTES = 5_000_000
SHIPPED_PARTS = ("dependencies", "optionalDependencies")
DEV_PART = "devDependencies"


def _reach[T](edges: Mapping[T, Iterable[T]], roots: Iterable[T]) -> set[T]:
    seen: set[T] = set()
    todo = list(roots)
    while todo:
        node = todo.pop()
        if node not in seen:
            seen.add(node)
            todo += edges.get(node, ())
    return seen


def split(
    nodes: Mapping[str, Package],
    edges: Mapping[str, Iterable[str]],
    shipped: Iterable[str],
    dev: Iterable[str],
) -> Split:
    """The packages only reached from the dev roots, and all the others. One reached from both,
    or from neither, is not dev only."""
    kept = _reach(edges, shipped)
    only = {nodes[n] for n in _reach(edges, dev) - kept if n in nodes}
    return only, set(nodes.values()) - only


def manifests(folder: Path) -> list[dict[str, Any]]:
    """Every package.json of the project a lockfile in `folder` belongs to: the folder's own and
    its workspaces', but not a folder below that has a lockfile of its own."""
    out = []
    for top, dirs, files in os.walk(folder):
        if Path(top) != folder and any(f in LOCKS for f in files):
            dirs[:] = []
            continue
        dirs[:] = sorted(d for d in dirs if d not in (".git", "node_modules"))
        path = Path(top) / "package.json"
        if "package.json" not in files or path.is_symlink():
            continue
        if path.stat().st_size > MAX_MANIFEST_BYTES:
            continue
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(doc, dict):
            out.append(doc)
    return out


def _wanted(docs: list[dict[str, Any]], parts: tuple[str, ...]) -> list[tuple[str, str]]:
    """(name, range) of everything the manifests list under these parts."""
    return [
        (str(name), str(spec))
        for doc in docs
        for part in parts
        for name, spec in (doc.get(part) or {}).items()
    ]


# --- yarn ---------------------------------------------------------------------------------------


def _name_of(spec: str) -> str:
    """ "@scope/name@npm:^1.0.0" -> "@scope/name"."""
    at = spec.find("@", 1)
    return spec[:at] if at > 0 else spec


def _pair(line: str) -> tuple[str, str]:
    """A dependency line of either yarn format: `"@a/b" "^1.0.0"` (v1), `"@a/b": ^1.0.0`."""
    s = line.strip()
    if s.startswith('"'):
        end = s.index('"', 1)
        name, rest = s[1:end], s[end + 1 :]
    else:
        name, _, rest = s.partition(" ")
    return name.rstrip(":"), rest.lstrip(": ").strip().strip('"')


class _Entry:
    def __init__(self, keys: list[str]) -> None:
        self.keys = keys
        self.version = ""
        self.resolution = ""
        self.deps: list[tuple[str, str]] = []
        self.peers: list[str] = []
        self.optional: set[str] = set()  # peers it can do without

    def names(self) -> set[str]:
        """The name it is installed under, and the package's own when that differs."""
        return {_name_of(self.keys[0]), _name_of(self.resolution or self.keys[0])}


def _yarn_entries(text: str) -> list[_Entry]:
    out: list[_Entry] = []
    part = meta = ""
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line.startswith(" "):
            keys = [k.strip() for k in line.rstrip().rstrip(":").replace('"', "").split(",")]
            out.append(_Entry(keys))
            part = ""
        elif not out:
            continue
        elif line.startswith("      "):
            # peerDependenciesMeta: "optional: true" under the peer's name.
            if part == "peerDependenciesMeta" and _pair(line) == ("optional", "true"):
                out[-1].optional.add(meta)
        elif line.startswith("    "):
            if part in SHIPPED_PARTS:
                out[-1].deps.append(_pair(line))
            elif part == "peerDependencies":
                out[-1].peers.append(_pair(line)[0])
            meta = _pair(line)[0]
        else:
            field, value = _pair(line)
            part = field if not value else ""
            if field == "version":
                out[-1].version = value
            elif field == "resolution":
                out[-1].resolution = value
    return [e for e in out if e.keys != ["__metadata"]]


def yarn(path: Path) -> Split:
    """yarn.lock, classic (v1) and berry: the same blocks, written a little differently."""
    entries = _yarn_entries(path.read_text(encoding="utf-8"))
    by_key = {key: i for i, e in enumerate(entries) for key in e.keys}
    by_name: dict[str, list[int]] = {}
    for i, e in enumerate(entries):
        for name in e.names():
            by_name.setdefault(name, []).append(i)

    def find(name: str, spec: str) -> list[int]:
        for key in (f"{name}@{spec}", f"{name}@npm:{spec}"):
            if key in by_key:
                return [by_key[key]]
        # A range the lockfile words differently (a patch, an alias): every version of it.
        return by_name.get(name, [])

    edges: dict[int, list[int]] = {}
    packages: dict[int, set[Package]] = {}
    for i, e in enumerate(entries):
        if "@workspace:" in e.resolution:
            # A workspace of the project: its entry mixes both kinds of dependency, so the walk
            # stops here and its package.json gives its roots instead.
            edges[i] = []
            continue
        edges[i] = [j for dep in e.deps for j in find(*dep)]
        # A peer is given by whoever uses the package: if this ships, some version of it does
        # (unless the package says it can do without that peer).
        needed = [peer for peer in e.peers if peer not in e.optional]
        edges[i] += [j for peer in needed for j in by_name.get(peer, [])]
        if e.version:
            packages[i] = {(name, e.version) for name in e.names()}
    docs = manifests(path.parent)
    shipped = [j for want in _wanted(docs, SHIPPED_PARTS) for j in find(*want)]
    dev = [j for want in _wanted(docs, (DEV_PART,)) for j in find(*want)]
    kept = _reach(edges, shipped)
    only = {i for i in _reach(edges, dev) if i not in kept}
    return (
        {p for i, found in packages.items() if i in only for p in found},
        {p for i, found in packages.items() if i not in only for p in found},
    )


# --- pnpm ---------------------------------------------------------------------------------------


def _pnpm_package(key: str) -> Package:
    """ "/@a/b@1.0.0(react@18.0.0)" (6 to 8), "@a/b@1.0.0" (9), "/@a/b/1.0.0_react@18" (5)."""
    plain = key.lstrip("/").split("(")[0]
    # Lockfile 5 puts the version after a slash; later ones after the last @ of the plain key.
    sep = "/" if "/" in plain and plain.rsplit("/", 1)[1][:1].isdigit() else "@"
    name, _, version = plain.rpartition(sep)
    if sep == "/":
        version = version.split("_")[0]
    return name, version


def pnpm(path: Path) -> Split:
    if path.stat().st_size > MAX_PNPM_BYTES:
        raise ValueError("too big to read")  # it says nothing, like a file that can't be read
    doc = yaml_load.safe_load(path.read_text(encoding="utf-8"))
    packages = doc.get("packages") or {}
    if any(isinstance(p, dict) and "dev" in p for p in packages.values()):
        # Lockfiles before version 9 say it per package.
        dev = {_pnpm_package(k) for k, p in packages.items() if p.get("dev") is True}
        return dev, {_pnpm_package(k) for k in packages} - dev
    snapshots = doc.get("snapshots") or {}
    nodes = {key: _pnpm_package(key) for key in snapshots}
    edges = {
        key: [
            f"{name}@{version}"
            for part in SHIPPED_PARTS
            for name, version in ((entry or {}).get(part) or {}).items()
        ]
        for key, entry in snapshots.items()
    }
    roots: dict[str, list[str]] = {part: [] for part in (*SHIPPED_PARTS, DEV_PART)}
    for importer in (doc.get("importers") or {}).values():  # the project and each workspace
        for part, into in roots.items():
            for name, entry in ((importer or {}).get(part) or {}).items():
                version = entry.get("version") if isinstance(entry, dict) else entry
                into.append(f"{name}@{version}")
    shipped = [root for part in SHIPPED_PARTS for root in roots[part]]
    return split(nodes, edges, shipped, roots[DEV_PART])
