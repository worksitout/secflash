"""Finds outdated JS libraries with known holes using retire.js signatures (Apache-2.0):
detects library and version from the file name, URL or content, then matches versions.

The data file is shipped with the app at one upstream commit (DATA_COMMIT, DATA_SHA256) and never
fetched by a scan; worker/data/retirejs/README.md says how to refresh it.
Uses: worker/data/retirejs/jsrepository.json. Used by: worker.jobs.js_checks,
worker.jobs.threats.inventory, worker.jobs.code_libs (and its match.py, loaded by file path).
"""

import contextlib
import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

REPO_FILE = Path(__file__).resolve().parents[2] / "data" / "retirejs" / "jsrepository.json"
VERSION = r"[0-9][0-9.a-z_\-]+"
# repository/jsrepository-v4.json of github.com/RetireJS/retire.js at this commit, byte for byte.
DATA_COMMIT = "0a997046b9a38c073dea8c864b015e515fc677ec"
DATA_SHA256 = "3602c6e405f1a32b62b92fee54b53d741e8eae0831fdcb3e8febb2155dcd3bfe"
# "jquery-3.5.0.min.js" gives "3.5.0.min": the ending is the file's, not the version's.
_MIN = re.compile(r"[.-]min$")


@lru_cache
def load_repo() -> dict[str, Any]:
    repo = json.loads(REPO_FILE.read_text(encoding="utf-8"))
    compiled: dict[str, Any] = {}
    for name, comp in repo.items():
        ex = comp.get("extractors", {})
        c: dict[str, list[re.Pattern[str]]] = {}
        for kind in ("uri", "filename", "filecontent"):
            pats = []
            for p in ex.get(kind, []):
                with contextlib.suppress(re.error):
                    pats.append(re.compile(p.replace("§§version§§", VERSION)))
            c[kind] = pats
        compiled[name] = {
            "extractors": c,
            "vulnerabilities": comp.get("vulnerabilities", []),
            "npmname": comp.get("npmname"),
        }
    return compiled


def npm_name(name: str) -> str:
    """The name npm and OSV use for a retire.js library ("moment.js" is "moment")."""
    comp = load_repo().get(name) or {}
    return str(comp.get("npmname") or name).lower()


def _parts(v: str) -> list[Any]:
    out: list[Any] = []
    for p in re.split(r"[.\-]", v.lower()):
        m = re.match(r"(\d+)(.*)", p)
        if m:
            out.append(int(m.group(1)))
            if m.group(2):
                out.append(m.group(2))
        elif p:
            out.append(p)
    return out


def version_lt(a: str, b: str) -> bool:
    pa, pb = _parts(a), _parts(b)
    for x, y in zip(pa, pb, strict=False):
        if x == y:
            continue
        if isinstance(x, int) and isinstance(y, int):
            return x < y
        if isinstance(x, int):  # 1.0.0 > 1.0.0-beta
            return False
        if isinstance(y, int):
            return True
        return str(x) < str(y)
    if len(pa) == len(pb):
        return False
    longer, shorter_is_a = (pb, True) if len(pb) > len(pa) else (pa, False)
    nxt = longer[min(len(pa), len(pb))]
    # 1.0 < 1.0.1, but 1.0-rc1 < 1.0
    if isinstance(nxt, int):
        return shorter_is_a
    return not shorter_is_a


def detect(url: str, content: str) -> list[tuple[str, str]]:
    found: set[tuple[str, str]] = set()
    filename = url.rsplit("/", 1)[-1].split("?", 1)[0]
    head = content[:200_000]
    for name, comp in load_repo().items():
        for kind, target in (("uri", url), ("filename", filename), ("filecontent", head)):
            for rx in comp["extractors"][kind]:
                m = rx.search(target)
                if m and m.groups():
                    found.add((name, _MIN.sub("", m.group(1))))
                    break
    return sorted(found)


def vulnerabilities(name: str, version: str) -> list[dict[str, Any]]:
    out = []
    for v in load_repo().get(name, {}).get("vulnerabilities", []):
        below = v.get("below")
        at_or_above = v.get("atOrAbove")
        if below and not version_lt(version, below):
            continue
        if at_or_above and version_lt(version, at_or_above):
            continue
        ids = v.get("identifiers", {})
        out.append(
            {
                "severity": v.get("severity", "medium"),
                "summary": ids.get("summary", ""),
                "cve": ids.get("CVE", []),
                "below": below,
            }
        )
    return out
