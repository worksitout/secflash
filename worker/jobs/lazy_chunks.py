"""Finds the app's lazy-loaded JS chunks (admin pages, settings, anything not loaded on the visited
pages) in the scripts the page visit saved, and downloads them so the JS and RE checks read them.
Reads webpack's chunk-URL function (`__webpack_require__.u`) and hashed chunk file names in strings
(Vite/Rollup `import("./x-AbC123.js")`, Next.js build manifests). First-party only, capped, and
every request goes through the SSRF guard (rule 14).
Uses: core.targets, worker.jobs.entities. Used by: worker.jobs.page_visit.
"""

import hashlib
import re
from collections.abc import Iterable
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx

from core.targets import TargetBlocked, get_capped, guarded_client
from worker.jobs.entities import is_third_party

MAX_CHUNKS = 40
MAX_TRIES = 80  # downloads attempted, found or not, so a page full of guesses stays cheap

# webpack's chunk URL: o.u=e=>"static/js/"+e+"."+{227:"48b3bb9f"}[e]+".chunk.js", up to the next
# runtime assignment (,o.g=) or statement end.
_WP_U = re.compile(
    r"""\.u\s*=\s*(?:function\s*\(\s*[\w$]+\s*\)\s*\{\s*return\s*|\(?\s*[\w$]+\s*\)?\s*=>\s*)"""
    r"""(.{1,20000}?)(?=[,;}]\s*[\w$]+\.[\w$]+\s*=|;\s*\}|\}\s*,)""",
    re.S,
)
_WP_MAP = re.compile(r"\{((?:\s*[\w$\"']+\s*:\s*[\"'][^\"']*[\"']\s*,?)+)\}")
_WP_PAIR = re.compile(r"""[\"']?([\w$-]+)[\"']?\s*:\s*[\"']([^\"']*)[\"']""")
_WP_LOAD = re.compile(r"\b[\w$]\.e\(\s*(\d+)\s*\)")
_STR = re.compile(r"""^\s*\(*\s*["'`]([^"'`]*)["'`]\s*\)*\s*$""")
# A quoted path to a .js/.mjs file whose name carries a build hash.
_CHUNK_PATH = re.compile(r"""["'`]((?:\.{1,2}/|/)?(?:[\w@~.-]+/)*[\w@~.-]+\.m?js)["'`]""")
_HASH_PART = re.compile(r"[._~-]([A-Za-z0-9_]{6,})(?=[.-]|$)")


def _hashed(path: str) -> bool:
    stem = path.rsplit("/", 1)[-1].rsplit(".", 1)[0].removesuffix(".chunk")
    for part in _HASH_PART.findall(stem):
        if any(ch.isdigit() for ch in part) or (part.lower() != part and part.upper() != part):
            return True
    return False


def _maps(expr: str) -> list[dict[str, str]]:
    return [dict(_WP_PAIR.findall(m.group(1))) for m in _WP_MAP.finditer(expr)]


def webpack_chunks(text: str) -> list[str]:
    """Chunk paths webpack's runtime would build, e.g. static/js/227.48b3bb9f.chunk.js."""
    out: list[str] = []
    for m in _WP_U.finditer(text):
        expr = m.group(1)
        maps = _maps(expr)
        hashes = maps[-1] if maps else {}
        names = maps[0] if len(maps) > 1 else {}
        ids = list(dict.fromkeys([*hashes, *names, *_WP_LOAD.findall(text)]))
        # Split on + outside the {...} maps, so each part is a string, the id, or a lookup.
        pieces = _WP_MAP.split(expr)  # text, map body, text, map body, ...
        flat = "".join(p if k % 2 == 0 else f"{{{k // 2}}}" for k, p in enumerate(pieces))
        parts = [p.strip() for p in flat.split("+")]
        for cid in ids:
            path = ""
            for part in parts:
                lit = _STR.match(part)
                if lit:
                    path += lit.group(1)
                elif "{" in part:
                    i = int(part[part.index("{") + 1 : part.index("}")])
                    value = maps[i].get(cid)
                    if value is None and "||" not in part:
                        path = ""
                        break
                    path += value or cid
                else:
                    path += cid  # the chunk id itself
            if path.endswith(("js", "mjs")):
                out.append(path)
    return list(dict.fromkeys(out))[:MAX_TRIES]


def string_chunks(text: str) -> list[str]:
    """Hashed .js paths named in strings: dynamic imports, Vite's preload list, Next manifests."""
    found = (m.group(1) for m in _CHUNK_PATH.finditer(text))
    return list(dict.fromkeys(p for p in found if _hashed(p) and "://" not in p))


def resolve(path: str, script_url: str) -> str:
    """Where the browser would fetch a chunk path named inside script_url."""
    if path.startswith(("./", "../")) or "/" not in path:
        return urljoin(script_url, path)  # ES module imports are relative to the importer
    parts = urlsplit(script_url)
    origin = f"{parts.scheme}://{parts.netloc}"
    if path.startswith("/"):
        return origin + path
    # "static/js/x.js" or "assets/x.js" is relative to the public path: the part of the script's
    # own path before that first folder (/_next/ for Next.js, / for most apps).
    first = path.split("/", 1)[0]
    i = parts.path.find(f"/{first}/")
    base = parts.path[: i + 1] if i >= 0 else "/"
    return origin + base + path


def references(url: str, text: str) -> list[str]:
    return list(dict.fromkeys(resolve(p, url) for p in webpack_chunks(text) + string_chunks(text)))


def _key(url: str) -> str:
    return url.split("#")[0].split("?")[0]


def fetch_chunks(
    cache: Path,
    js_files: list[dict[str, Any]],
    app_host: str,
    allowed_ports: Iterable[int],
    max_bytes: int,
) -> tuple[list[dict[str, Any]], int]:
    """Download the lazy chunks the saved scripts point at (and the ones those point at), save them
    to the JS cache and return their js_files entries plus how many downloads were tried."""
    known = {_key(f["url"]) for f in js_files}
    todo: list[tuple[str, str]] = []  # (chunk url, page it came from)

    def add_refs(url: str, text: str, page: str) -> None:
        for ref in references(url, text):
            host = urlsplit(ref).hostname or ""
            if _key(ref) not in known and not is_third_party(host, app_host):
                known.add(_key(ref))
                todo.append((ref, page))

    for f in js_files:
        if "#inline-" in f["url"] or is_third_party(urlsplit(f["url"]).hostname or "", app_host):
            continue
        path = cache / f"{f['sha256']}.js"
        if path.exists():
            add_refs(f["url"], path.read_text(encoding="utf-8", errors="replace"), f["page"])
    out: list[dict[str, Any]] = []
    tries = 0
    with guarded_client(allowed_ports, timeout=15) as client:
        while todo and len(out) < MAX_CHUNKS and tries < MAX_TRIES:
            url, page = todo.pop(0)
            tries += 1
            try:
                r, body = get_capped(client, url, max_bytes)
            except (httpx.HTTPError, TargetBlocked):
                continue
            # A single-page app answers unknown paths with its HTML page, not a 404.
            if r.status_code != 200 or not body.strip() or body.lstrip()[:1] == b"<":
                continue
            sha = hashlib.sha256(body).hexdigest()
            (cache / f"{sha}.js").write_bytes(body)
            out.append({"url": url[:1000], "sha256": sha, "page": page, "lazy": True})
            add_refs(url, body.decode("utf-8", errors="replace"), page)
    return out, tries
