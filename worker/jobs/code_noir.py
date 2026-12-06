"""OWASP Noir (MIT) in the code scan: lists every route the repo's source declares, with its
parameters and the file and line, for the Routes tab of Inventory. A static read of the clone:
nothing is sent to the site (no -u, no --probe), the AI analyzer stays off (no --ai-provider, and
Noir gets a bare environment with no NOIR_ keys and its own empty home folder), no passive scan,
no export. Only Noir's framework login taggers run (express_auth, flask_auth...), so a route the
code guards says "login". Routes Noir read only from an API description, a HAR or another
document are left out: those are not the code (the OpenAPI file is compared on its own,
worker.jobs.code_openapi).
Uses: subprocess (the noir binary), json. Used by: worker.jobs.code_route_map, tests.
"""

import json
import os
import shutil
import subprocess  # noqa: S404 (a fixed binary and arguments, no shell)
from pathlib import Path
from typing import Any

TIMEOUT = 300  # seconds; a big monorepo takes Noir about a minute
MAX_ROUTES = 2000
MAX_PARAMS = 40  # per route
MAX_OUTPUT = 50_000_000
NAME = 255  # longest kept path, parameter name or file path
# Noir's technologies that read documents, not code (its catalogue's specification.yml).
DOCUMENTS = frozenset(
    {
        "asyncapi", "bruno", "burp", "caido", "graphql_operation", "graphql_sdl", "har",
        "hoppscotch", "http_file", "hurl", "insomnia", "mitmproxy", "oas2", "oas3", "openrpc",
        "postman", "raml", "smithy", "thunder_client", "typespec", "wsdl", "zap_sites_tree",
    }
)  # fmt: skip
DOCUMENT_ENDINGS = (".json", ".yaml", ".yml", ".har", ".raml", ".http", ".hurl", ".bru")
NOT_HTTP = ("mobile-scheme", "android-intent", "universal-link", "android-provider", "cli")
METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
# Noir's param_type names, as the Routes tab words them. Body fields have three spellings.
WHERE = {"path": "path", "query": "query", "json": "body", "form": "body", "body": "body",
         "header": "header", "cookie": "cookie"}  # fmt: skip
# Access::Kind in Noir's order, for a report that wrote the kind as a number.
KINDS = ("role", "permission", "scope", "authenticated", "anonymous", "deny", "unresolved")


# Noir's framework-specific login taggers (noir list taggers, v1.5.0): static reads of the code.
AUTH_TAGGERS = (
    "adonisjs_auth", "aspnet_auth", "crystal_auth", "django_auth", "elixir_auth", "express_auth",
    "fastapi_auth", "fastendpoints_auth", "flask_auth", "go_auth", "hono_auth", "java_misc_auth",
    "js_misc_auth", "ktor_auth", "medusa_auth", "micronaut_auth", "nestjs_auth", "nextjs_auth",
    "perl_auth", "php_auth", "python_misc_auth", "quarkus_auth", "ruby_auth", "rust_auth",
    "scala_auth", "spring_auth", "swift_auth",
)  # fmt: skip


def cmd(root: str, out: str) -> list[str]:
    return [
        "noir", "-b", root, "-f", "json", "-o", out,
        "--no-log", "--no-color", "--no-spinner", "--cache-disable",
        "--use-taggers", ",".join(AUTH_TAGGERS),
    ]  # fmt: skip


def _env(home: Path) -> dict[str, str]:
    """Only what a program needs to start: no NOIR_AI_KEY or other setting can reach Noir. Its
    config folder (NOIR_HOME) is an empty one inside the scan's work folder."""
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(home),
        "NOIR_HOME": str(home),
        "LANG": "C.UTF-8",
    }


def _text(value: object) -> str:
    return value[:NAME] if isinstance(value, str) else ""


def _kind(atom: dict[str, Any]) -> str:
    kind = atom.get("kind")
    if isinstance(kind, int) and 0 <= kind < len(KINDS):
        return KINDS[kind]
    return str(kind or "").lower()


def access(endpoint: dict[str, Any]) -> str:
    """What the code says a caller must hold: "role:<name>" for a role, permission or scope,
    "login" for any signed-in user, "" when Noir read no guard. Only guards Noir resolved count."""
    needs = ""
    for tag in endpoint.get("tags") or []:
        if not isinstance(tag, dict):
            continue
        if tag.get("name") == "auth" and str(tag.get("tagger") or "").endswith("_auth"):
            needs = "login"  # "Protected by Passport.js jwt strategy"
        for clause in tag.get("requires") or []:
            atoms = clause.get("any_of") if isinstance(clause, dict) else None
            kinds = [(_kind(a), _text(a.get("value"))) for a in atoms or [] if isinstance(a, dict)]
            if not kinds or any(k in ("anonymous", "unresolved") for k, _ in kinds):
                continue  # a clause anyone meets, or one Noir couldn't read, proves nothing
            for kind, value in kinds:
                if kind in ("role", "permission", "scope") and value:
                    return f"role:{value}"
                if kind == "authenticated":
                    needs = "login"
    return needs


def _code_paths(endpoint: dict[str, Any]) -> list[tuple[str, int]]:
    found = endpoint.get("details")
    details: dict[str, Any] = found if isinstance(found, dict) else {}
    out = []
    for place in details.get("code_paths") or []:
        if isinstance(place, dict) and isinstance(place.get("path"), str):
            line = place.get("line")
            out.append((place["path"], line if isinstance(line, int) else 0))
    return out


def _relative(path: str, root: str) -> str:
    """Noir names files from the base path it was given; the table shows repo paths."""
    clean = path.replace("\\", "/")
    base = root.replace("\\", "/").rstrip("/") + "/"
    return clean[len(base) :] if clean.startswith(base) else clean.removeprefix("./")


def from_code(endpoint: dict[str, Any]) -> bool:
    """A route some source file declares, not one only a document lists."""
    found = endpoint.get("details")
    details: dict[str, Any] = found if isinstance(found, dict) else {}
    places = _code_paths(endpoint)
    if not places:
        return False
    if details.get("technology") not in DOCUMENTS:
        return True
    return any(not p.lower().endswith(DOCUMENT_ENDINGS) for p, _ in places)


def _params(endpoint: dict[str, Any]) -> list[dict[str, str]]:
    seen: dict[tuple[str, str], None] = {}
    for param in endpoint.get("params") or []:
        if not isinstance(param, dict):
            continue
        where = WHERE.get(str(param.get("param_type") or ""), "")
        name = _text(param.get("name"))
        if where and name:
            seen.setdefault((where, name))
    return [{"in": w, "name": n} for w, n in list(seen)[:MAX_PARAMS]]


def parse(report: Any, root: str) -> dict[str, Any]:
    """Noir's JSON report as the rows the Routes tab keeps: method, path, parameters, the first
    file and line, how many other places declare it, and the access the code asks for."""
    endpoints = report.get("endpoints") if isinstance(report, dict) else None
    rows: dict[tuple[str, str], dict[str, Any]] = {}
    dropped = 0
    for endpoint in endpoints or []:
        if not isinstance(endpoint, dict) or not from_code(endpoint):
            continue
        url, method = _text(endpoint.get("url")), str(endpoint.get("method") or "").upper()
        if endpoint.get("protocol") in NOT_HTTP or url.startswith(("ws://", "wss://")):
            continue
        if not url.startswith("/") or method not in METHODS:
            continue
        key = (method, url)
        if key not in rows and len(rows) >= MAX_ROUTES:
            dropped += 1
            continue
        places = [(_relative(p, root), line) for p, line in _code_paths(endpoint)]
        code = [p for p in places if not p[0].lower().endswith(DOCUMENT_ENDINGS)] or places
        row = rows.setdefault(
            key,
            {
                "method": method,
                "path": url,
                "params": [],
                "file": _text(code[0][0]),
                "line": code[0][1],
                "places": 0,
                "access": "",
            },
        )
        row["places"] += len(code)
        known = {(p["in"], p["name"]) for p in row["params"]}
        row["params"] += [p for p in _params(endpoint) if (p["in"], p["name"]) not in known]
        row["params"] = row["params"][:MAX_PARAMS]
        row["access"] = row["access"] or access(endpoint)
    errors = report.get("errors") if isinstance(report, dict) else None
    return {
        "routes": sorted(rows.values(), key=lambda r: (r["path"], METHODS.index(r["method"]))),
        "routes_left_out": dropped,
        "capped": dropped > 0,
        "analyzer_errors": len(errors) if isinstance(errors, list) else 0,
    }


def run(root: Path, work: Path) -> tuple[dict[str, Any] | None, str]:
    """Noir's routes for the clone, and what happened, for the scanners list."""
    exe = shutil.which("noir")
    if exe is None:
        return None, "not installed"
    home = work / "noir-home"
    home.mkdir(parents=True, exist_ok=True)
    out = work / "noir.json"
    try:
        proc = subprocess.run(  # noqa: S603
            [exe, *cmd(str(root), str(out))[1:]],
            stdout=subprocess.DEVNULL,  # it prints the report as well as writing it
            stderr=subprocess.PIPE,
            text=True,
            timeout=TIMEOUT,
            check=False,
            env=_env(home),
            cwd=str(work),
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, f"failed: {str(exc)[:200]}"
    if proc.returncode != 0 or not out.is_file():
        return None, f"failed: noir exited {proc.returncode}: {proc.stderr.strip()[-200:]}"
    if out.stat().st_size > MAX_OUTPUT:
        return None, "failed: its report was too big to read"
    try:
        found = parse(json.loads(out.read_text(encoding="utf-8")), str(root))
    except ValueError as exc:
        return None, f"unreadable output: {str(exc)[:200]}"
    note = f"ran: {len(found['routes'])} routes"
    if found["capped"]:
        note += f", {found['routes_left_out']} more left out"
    return found, note
