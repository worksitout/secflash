"""Reads the hosting config files at the top of a repo or an app folder (vercel.json,
netlify.toml, wrangler.toml, fly.toml, render.yaml) as data, never run. Four checks, each one a
plain fact about the file: a header that lets any site read responses, a key written in as a
value, a Fly service that doesn't force https, and a Render database open to every address. A
fifth reads a vercel.json's scheduled jobs and flags the ones whose route checks no secret (see
.crons). It also notes which security headers the file sets, as a fact for the page and not a
finding: an app can set them in code instead.
Uses: json, tomllib, worker.jobs.yaml_load (safe loading), worker.jobs.code_agents.checks
(named_secret), worker.jobs.security.gitleaks, .crons, .model.
Used by: worker.jobs.cloud_setup, tests/test_cloud_setup_hosting.py.
"""

import json
import tomllib
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from worker.jobs import yaml_load
from worker.jobs.cloud_setup import crons
from worker.jobs.cloud_setup.model import Place
from worker.jobs.code_agents.checks import named_secret
from worker.jobs.security import gitleaks

CORS, SECRET, FLY_HTTP, RENDER_DB = "cors_wildcard", "secret", "fly_no_https", "render_db_open"
CRON = "cron_open"
FILES = {
    "vercel.json": "Vercel",
    "netlify.toml": "Netlify",
    "wrangler.toml": "Cloudflare Workers",
    "fly.toml": "Fly.io",
    "render.yaml": "Render",
}
SECURITY_HEADERS = (
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
)
_BY_LOWER = {h.lower(): h for h in SECURITY_HEADERS}
_EVERY_ADDRESS = ("0.0.0.0/0", "::/0")  # noqa: S104 (compared, never bound)


def host_of(rel: str) -> str | None:
    """The host a config file belongs to, by its file name."""
    return FILES.get(rel.rsplit("/", 1)[-1])


@dataclass
class Read:
    found: dict[str, list[Place]] = field(
        default_factory=lambda: {k: [] for k in (CORS, SECRET, FLY_HTTP, RENDER_DB, CRON)}
    )
    # The security headers the file sets; None for a host whose file can't set headers.
    headers: list[str] | None = None
    # Vercel only: the scheduled jobs as {path, schedule, file, state}.
    crons: list[dict[str, Any]] = field(default_factory=list)


def _line(text: str, needle: str) -> int:
    at = text.find(needle) if needle else -1
    return text.count("\n", 0, at) + 1 if at >= 0 else 0


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def load(rel: str, text: str) -> dict[str, Any] | None:
    """The file as data; None when it can't be read as what its name says."""
    name = rel.rsplit("/", 1)[-1]
    try:
        if name.endswith(".json"):
            doc = json.loads(text)
        elif name.endswith(".toml"):
            doc = tomllib.loads(text)
        else:
            doc = yaml_load.safe_load(text)
    except (ValueError, yaml.YAMLError, RecursionError):
        return None
    return doc if isinstance(doc, dict) else None


def _vercel(doc: dict[str, Any]) -> tuple[list[tuple[str, str, str]], list[tuple[str, str]]]:
    headers = [
        (str(rule.get("source", "")), str(h.get("key", "")), str(h.get("value", "")))
        for rule in _list(doc.get("headers"))
        if isinstance(rule, dict)
        for h in _list(rule.get("headers"))
        if isinstance(h, dict)
    ]
    env = {**_dict(doc.get("env")), **_dict(_dict(doc.get("build")).get("env"))}
    # "@name" points at a secret stored at Vercel: a reference, not a value.
    values = [(k, v) for k, v in env.items() if isinstance(v, str) and not v.startswith("@")]
    return headers, values


def _netlify(doc: dict[str, Any]) -> tuple[list[tuple[str, str, str]], list[tuple[str, str]]]:
    headers = [
        (str(rule.get("for", "")), str(k), str(v))
        for rule in _list(doc.get("headers"))
        if isinstance(rule, dict)
        for k, v in _dict(rule.get("values")).items()
    ]
    env = dict(_dict(_dict(doc.get("build")).get("environment")))
    for context in _dict(doc.get("context")).values():
        env.update(_dict(_dict(context).get("environment")))
    return headers, [(k, v) for k, v in env.items() if isinstance(v, str)]


def _wrangler(doc: dict[str, Any]) -> list[tuple[str, str]]:
    env = dict(_dict(doc.get("vars")))
    for scope in _dict(doc.get("env")).values():
        env.update(_dict(_dict(scope).get("vars")))
    return [(k, v) for k, v in env.items() if isinstance(v, str)]


def _render_vars(doc: dict[str, Any]) -> Iterator[tuple[str, str]]:
    groups = [*_list(doc.get("services")), *_list(doc.get("envVarGroups"))]
    for group in groups:
        for var in _list(_dict(group).get("envVars")):
            if isinstance(var, dict) and isinstance(var.get("value"), str):
                yield str(var.get("key", "")), var["value"]


def _render(doc: dict[str, Any]) -> tuple[list[tuple[str, str, str]], list[tuple[str, str]]]:
    headers = [
        (str(h.get("path", "")), str(h.get("name", "")), str(h.get("value", "")))
        for service in _list(doc.get("services"))
        for h in _list(_dict(service).get("headers"))
        if isinstance(h, dict)
    ]
    return headers, list(_render_vars(doc))


def _fly_http(doc: dict[str, Any], text: str) -> list[Place]:
    out = []
    web = doc.get("http_service")
    if isinstance(web, dict) and web.get("force_https") is not True:
        out.append(Place(_line(text, "[http_service]"), "[http_service]"))
    for service in _list(doc.get("services")):
        for port in _list(_dict(service).get("ports")):
            plain = "http" in _list(_dict(port).get("handlers"))
            if plain and _dict(port).get("force_https") is not True:
                number = _dict(port).get("port", "")
                out.append(Place(_line(text, f"port = {number}"), f"services port {number}"))
    return out


def _render_db(doc: dict[str, Any], text: str) -> list[Place]:
    out = []
    for db in _list(doc.get("databases")):
        allowed = _list(_dict(db).get("ipAllowList"))
        sources = {str(_dict(entry).get("source", "")) for entry in allowed}
        if sources.intersection(_EVERY_ADDRESS):
            name = str(_dict(db).get("name", ""))
            out.append(Place(_line(text, "0.0.0.0/0") or _line(text, "::/0"), f"database {name}"))
    return out


def _read_crons(out: Read, rel: str, text: str, doc: dict[str, Any], root: Path | None) -> None:
    found = crons.read_crons(doc, text)
    if root is None:
        rows = [{**c, "file": None, "state": crons.UNKNOWN} for c in found]
    else:
        rows = crons.rows(root, rel, found)
    for row, c in zip(rows, found, strict=True):
        if row["state"] == crons.OPEN:
            out.found[CRON].append(Place(c["line"], row["path"]))
    out.crons = [{k: r[k] for k in ("path", "schedule", "file", "state")} for r in rows]


def read(rel: str, text: str, doc: dict[str, Any], root: Path | None = None) -> Read:
    """What one hosting config file says, by check. `root` is the repo, to find the routes of a
    vercel.json's scheduled jobs; without it their state is unknown."""
    host = host_of(rel)
    out = Read()
    headers: list[tuple[str, str, str]] = []
    values: list[tuple[str, str]] = []
    if host == "Vercel":
        headers, values = _vercel(doc)
        out.headers = []
        _read_crons(out, rel, text, doc, root)
    elif host == "Netlify":
        headers, values = _netlify(doc)
        out.headers = []
    elif host == "Cloudflare Workers":
        values = _wrangler(doc)
    elif host == "Fly.io":
        values = [(k, v) for k, v in _dict(doc.get("env")).items() if isinstance(v, str)]
        out.found[FLY_HTTP] = _fly_http(doc, text)
    elif host == "Render":
        headers, values = _render(doc)
        out.headers = []
        out.found[RENDER_DB] = _render_db(doc, text)
    for path, name, value in headers:
        known = _BY_LOWER.get(name.lower())
        if known and out.headers is not None and known not in out.headers:
            out.headers.append(known)
        if name.lower() == "access-control-allow-origin" and value.strip() == "*":
            out.found[CORS].append(Place(_line(text, name), path or "every path"))
    # gitleaks' rules by line; a key that is public by design is no finding here.
    rules = {h["line"]: h["rule"] for h in gitleaks.scan_text(text) if not h["public"]}
    for name, value in values:
        if named_secret(name, value):
            line = _line(text, value)
            rule = rules.pop(line, "")
            out.found[SECRET].append(Place(line, name + (f" ({rule})" if rule else "")))
    out.found[SECRET] += [Place(n, f"line {n}: {rule}") for n, rule in sorted(rules.items())]
    return out
