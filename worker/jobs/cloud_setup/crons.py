"""Reads the scheduled jobs in a vercel.json (`crons`) and says, for each route, whether its file
checks a secret before it does the work. Files are read as text only, never run: no symlink is
followed, nothing outside the repo is read, and a file over the size cap counts as not read. The
answer never raises a false alarm on purpose: "open" only when the route's file was read and
shows no sign of a secret check and no call to something that might be one. A route file that
only passes on a handler from another module (a package of the same repo, a tsconfig path) is
judged by the file that holds the handler; when that file can't be read the answer is unknown.
Uses: json, re, posixpath, pathlib, .js_imports (which file an import names).
Used by: worker.jobs.cloud_setup.hosting, tests/test_cloud_setup_crons.py.
"""

import json
import posixpath
import re
from pathlib import Path
from typing import Any

from worker.jobs.cloud_setup.js_imports import Repo, handler_specs, safe_read

MAX_CRONS = 50
MAX_IMPORTS = 8
CHECKED, OPEN, UNKNOWN = "checked", "open", "unknown"
_APP_EXT = ("ts", "js", "tsx", "jsx", "mjs")
_FUNC_EXT = ("ts", "js", "mjs", "py", "go")
_NAMED = r"\w*(?:SECRET|TOKEN|KEY|PASSWORD)"
# Where a caller's secret can arrive: a header, or a query parameter (?secret=...).
_HEADER = re.compile(
    r"headers\.get\(|headers\(\)|req\.headers|request\.headers|self\.headers"
    r"|searchParams\.get\(|req\.query|request\.query"
)
_ENV_SECRET = re.compile(
    rf"""(?:process\.env|\benv)(?:\.|\[\s*["']){_NAMED}|os\.(?:environ|getenv)\W{{1,4}}{_NAMED}""",
    re.IGNORECASE,
)
_VERIFIER = re.compile(r"verifySignature|verify_signature|timingSafeEqual|compare_digest")
_HELPER = re.compile(r"auth|verify|session|guard|protect", re.IGNORECASE)
_IMPORTED_NAMES = re.compile(r"\bimport\s+([^\"';]+?)\s+from\b")
_NAME = re.compile(r"[A-Za-z_$][\w$]*")
_FROM = re.compile(r"(?:\bfrom\s*|\bimport\s*\(?\s*|\brequire\(\s*)[\"']([^\"']+)[\"']")
_CALL = re.compile(r"([A-Za-z_$][\w$]*)\s*\(")
_MIDDLEWARE = tuple(f"middleware.{e}" for e in ("ts", "js", "mjs"))


def read_crons(doc: dict[str, Any], text: str) -> list[dict[str, Any]]:
    """The `crons` of a vercel.json: path, schedule and the line of the path in the file."""
    out: list[dict[str, Any]] = []
    crons = doc.get("crons")
    for item in crons if isinstance(crons, list) else []:
        if not isinstance(item, dict) or not isinstance(item.get("path"), str):
            continue
        at = text.find(json.dumps(item["path"]))
        schedule = item.get("schedule")
        out.append(
            {
                "path": item["path"],
                "schedule": schedule if isinstance(schedule, str) else "",
                "line": text.count("\n", 0, at) + 1 if at >= 0 else 0,
            }
        )
        if len(out) >= MAX_CRONS:
            break
    return out


def _join(base: str, rel: str) -> str:
    return posixpath.normpath(posixpath.join(base, rel))


def _route_candidates(base: str, path: str) -> list[str]:
    """Where a route's code may live, most likely first."""
    p = path.split("?", 1)[0].split("#", 1)[0].strip("/")
    if not p or ".." in p.split("/"):
        return []
    out = []
    for prefix in ("app", "src/app"):
        out += [_join(base, f"{prefix}/{p}/route.{e}") for e in _APP_EXT]
    for prefix in ("pages", "src/pages"):
        out += [_join(base, f"{prefix}/{p}.{e}") for e in _APP_EXT]
        out += [_join(base, f"{prefix}/{p}/index.{e}") for e in _APP_EXT]
    if p.startswith("api/"):
        out += [_join(base, f"{p}.{e}") for e in _FUNC_EXT]
        out += [_join(base, f"{p}/index.{e}") for e in _FUNC_EXT]
    return list(dict.fromkeys(out))


def _imported(repo: Repo, route: str, text: str) -> list[str]:
    """The text of the repo files the route imports directly (one hop)."""
    out: list[str] = []
    for spec in dict.fromkeys(_FROM.findall(text)):
        found = repo.resolve(route, spec)
        if found is not None:
            out.append(found[1])
        if len(out) >= MAX_IMPORTS:
            break
    return out


def _checks_secret(text: str) -> bool:
    if _VERIFIER.search(text):
        return True
    return bool(_HEADER.search(text) and _ENV_SECRET.search(text))


def _names_a_helper(text: str) -> bool:
    """An imported or called name that looks like an auth helper we may not have followed."""
    names = _CALL.findall(text)
    for clause in _IMPORTED_NAMES.findall(text):
        names += _NAME.findall(clause)
    return any(_HELPER.search(n) for n in names)


def _middleware_covers(root: Path, base: str, path: str) -> bool:
    """A middleware file next to the app that mentions the path's prefix, or has no matcher (so
    it runs on every path)."""
    full = "/" + path.split("?", 1)[0].strip("/")
    first = "/" + full.strip("/").split("/", 1)[0]
    parent = full.rsplit("/", 1)[0]
    for folder in (base, _join(base, "src")):
        for name in _MIDDLEWARE:
            body = safe_read(root, _join(folder, name))
            if body is not None and ("matcher" not in body or first in body or parent in body):
                return True
    return False


def _passed_on(repo: Repo, route: str, text: str) -> str:
    """The state of a route with no secret check in sight. One with code of its own is open.
    One that only passes on a handler from another module is judged by the file that holds the
    handler, read like a route; unknown when that file is not one we could read."""
    states = []
    for spec in handler_specs(text):
        found = repo.resolve(route, spec)
        if found is None:
            return UNKNOWN
        file, body = found
        if _checks_secret("\n".join([body, *_imported(repo, file, body)])):
            states.append(CHECKED)
        else:
            states.append(UNKNOWN if _names_a_helper(body) else OPEN)
    if states and all(state == CHECKED for state in states):
        return CHECKED
    return UNKNOWN if UNKNOWN in states else OPEN


def classify(root: Path, base: str, path: str, repo: Repo | None = None) -> tuple[str | None, str]:
    """(the route's file or None, checked/open/unknown) for one cron path. `base` is the folder
    the vercel.json sits in, repo-relative ("." at the top)."""
    repo = repo or Repo(root, base)
    for cand in _route_candidates(base, path):
        text = safe_read(root, cand)
        if text is None:
            continue
        if _checks_secret("\n".join([text, *_imported(repo, cand, text)])):
            return cand, CHECKED
        if _names_a_helper(text) or _middleware_covers(root, base, path):
            return cand, UNKNOWN
        return cand, _passed_on(repo, cand, text)
    return None, UNKNOWN


def rows(root: Path, rel: str, found: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The page's rows for the vercel.json at `rel`: path, schedule, file and state."""
    base = posixpath.dirname(rel) or "."
    out = []
    repo = Repo(root, base)
    for c in found:
        file, state = classify(root, base, c["path"], repo)
        out.append({"path": c["path"], "schedule": c["schedule"], "file": file, "state": state})
    return out
