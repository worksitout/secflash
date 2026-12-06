"""What the Inventory reads out of an app's stored CycloneDX SBOM and keeps no second copy of: each
package's licence, and whether it is a direct or an indirect dependency. Direct and indirect are
None when the lockfile's graph is flat: trivy can't tell them apart there, and neither can we.
A small in-memory cache keeps the answer per SBOM, so paging through a big list unzips it once.
Uses: app.services.sbom. Used by: app.services.inventory.
"""

import json
from collections import OrderedDict
from dataclasses import dataclass
from threading import Lock
from typing import Any

from sqlalchemy.orm import Session

from app.models import App
from app.services import sbom

KEPT = 4  # SBOMs held in memory
LIBRARY = "library"


@dataclass(frozen=True)
class Facts:
    licence: str = ""
    direct: bool | None = None


def _licence(component: dict[str, Any]) -> str:
    names: list[str] = []
    found = component.get("licenses")
    for entry in found if isinstance(found, list) else []:
        if not isinstance(entry, dict):
            continue
        body = entry.get("license")
        named = body if isinstance(body, dict) else {}
        name = entry.get("expression") or named.get("id") or named.get("name")
        if name and str(name) not in names:
            names.append(str(name))
    return " AND ".join(names)


def dependency_edges(doc: dict[str, Any]) -> dict[str, list[str]]:
    found = doc.get("dependencies")
    out: dict[str, list[str]] = {}
    for entry in found if isinstance(found, list) else []:
        if isinstance(entry, dict) and isinstance(entry.get("dependsOn"), list):
            out[str(entry.get("ref"))] = [str(d) for d in entry["dependsOn"]]
    return out


def reachable(edges: dict[str, list[str]], start: list[str]) -> set[str]:
    seen: set[str] = set()
    todo = list(start)
    while todo:
        ref = todo.pop()
        if ref not in seen:
            seen.add(ref)
            todo.extend(edges.get(ref, []))
    return seen


def _top_refs(doc: dict[str, Any], kinds: dict[str, str], edges: dict[str, list[str]]) -> list[str]:
    """The lockfile nodes under the repo: trivy makes one application component per lockfile."""
    meta = doc.get("metadata")
    root = meta.get("component") if isinstance(meta, dict) else None
    top = str(root.get("bom-ref")) if isinstance(root, dict) else ""
    return [top, *(r for r in edges.get(top, []) if kinds.get(r) != LIBRARY)]


def _graph(doc: dict[str, Any], kinds: dict[str, str]) -> dict[str, bool]:
    """Component ref to direct (True) or indirect (False). Under a lockfile sit its direct packages,
    or one root package (the app itself) with them below it. A lockfile whose packages have nothing
    below them is flat, so it says nothing."""
    edges = dependency_edges(doc)
    direct: set[str] = set()
    every: set[str] = set()
    for holder in _top_refs(doc, kinds, edges):
        kids = [r for r in edges.get(holder, []) if kinds.get(r) == LIBRARY]
        if len(kids) == 1 and edges.get(kids[0]):
            kids = edges[kids[0]]
        if not any(edges.get(k) for k in kids):
            continue
        direct |= set(kids)
        every |= reachable(edges, kids)
    return {ref: ref in direct for ref in every}


def facts(doc: dict[str, Any]) -> dict[str, Facts]:
    """Facts by purl. A package listed twice keeps its licence, and direct wins."""
    found = doc.get("components")
    rows = [c for c in (found if isinstance(found, list) else []) if isinstance(c, dict)]
    kinds = {str(c.get("bom-ref")): str(c.get("type")) for c in rows}
    graph = _graph(doc, kinds)
    out: dict[str, Facts] = {}
    for c in rows:
        purl = c.get("purl")
        if not isinstance(purl, str):
            continue
        key = purl[:512]
        seen = out.get(key, Facts())
        direct = graph.get(str(c.get("bom-ref")))
        out[key] = Facts(
            licence=seen.licence or _licence(c),
            direct=seen.direct if direct is None or seen.direct else direct,
        )
    return out


_cache: OrderedDict[tuple[int, str], dict[str, Facts]] = OrderedDict()
_lock = Lock()


def _keep(key: tuple[int, str], value: dict[str, Facts]) -> None:
    with _lock:
        _cache[key] = value
        _cache.move_to_end(key)
        while len(_cache) > KEPT:
            _cache.popitem(last=False)


def read_facts(db: Session, app: App) -> tuple[dict[str, Facts], bool]:
    """(facts by purl, whether a code scan left an SBOM of the app's repo). An SBOM that can't be
    read counts as there, with no facts: the list still shows without licences."""
    info = sbom.info(db, app)
    if info is None:
        return {}, False
    key = (app.id, f"{info['made_at']}:{info['commit']}")
    with _lock:
        cached = _cache.get(key)
    if cached is not None:
        return cached, True
    found = sbom.read(db, app)
    if found is None:
        return {}, False
    try:
        doc = json.loads(found[1])
        value = facts(doc) if isinstance(doc, dict) else {}
    except ValueError:
        value = {}
    _keep(key, value)
    return value, True
