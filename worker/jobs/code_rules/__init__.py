"""Hole-finding rules for apps made with AI coding tools, part of the code scan (SF-SEC-721 to 727
and 750 to 756): Supabase tables and policies read from the repo's SQL files (no row-level
security, none with no policy, a policy open to everyone), the rest of what those SQL files can
show (privileged functions, views, grants, roles, policies that trust user_metadata, SQL built
inside a function), a service_role key where it reaches the browser, a route that spends money or
touches private data with no login check, a payment webhook that never checks its signature, and
a login route with no rate limit. Files are only read as text, never run, and the route rules are
guesses worded "it looks like". One issue per kind per file, lines in the evidence; only names we
build (a table, a route, a variable) are stored, never code. A file it couldn't read keeps its
old issues open and no kind is passed while any file was left out.
Uses: worker.jobs.code_rules.{sqlpolicy,sqlfunctions,sqlaccess,browserkeys,handlers,routechecks,
facts}, core.codes, core.findings, core.repo_scope, worker.jobs.repo_scan (file caps).
Used by: worker.jobs.code_scan.
"""

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import quote

from core import repo_routes
from core.codes import resolve
from core.codes.repo_rules import PREFIX
from core.findings import SEVERITY_RANK, Category, FindingIn, Severity
from core.repo_scope import path_in_scope
from worker.jobs.code_rules import (
    browserkeys,
    facts,
    handlers,
    routechecks,
    signals,
    sqlaccess,
    sqlfunctions,
    sqlpolicy,
)
from worker.jobs.code_rules.model import Place
from worker.jobs.repo_scan import SKIP_DIRS, read_small, storable

MAX_FILES = 5000
MAX_LINES = 20
MAX_LISTED = 20
MAX_UNITS = 3000
KINDS = (
    "rls_off",
    "rls_no_policy",
    "rls_open",
    "service_key_client",
    "no_auth",
    "webhook_unsigned",
    "no_rate_limit",
    "definer_no_path",
    "definer_exposed",
    "view_no_invoker",
    "policy_user_metadata",
    "broad_grant",
    "role_bypassrls",
    "dynamic_sql",
)
SUMMARY = {
    "rls_off": "The SQL files in this repo never turn on row-level security for: {what}. The live "
    "Supabase check reads the project itself; this one reads your code, so it also catches a "
    "table before it is deployed. If you turned it on in the dashboard, close this.",
    "rls_no_policy": "Row-level security is on and no policy was found in this repo for: {what}. "
    "The browser gets no rows from it. That is right for a table only your server uses.",
    "rls_open": "A policy in your code lets everyone through on a table that holds one user's "
    "rows: {what}.",
    "service_key_client": "The Supabase service_role key, which skips every row-level security "
    "rule, is reachable from the browser: {what}.",
    "no_auth": "It looks like a route spends money or reaches private data and nothing checks "
    "who is asking: {what}. A check this scan can't see (another file, a gateway) would make "
    "this a false alarm.",
    "webhook_unsigned": "It looks like a payment webhook acts on events without verifying who "
    "sent them: {what}. If the check is in a file this scan doesn't connect, close this.",
    "no_rate_limit": "It looks like nothing limits how often a login route can be called: "
    "{what}. A limit set outside the repo (Supabase's own auth limits, a firewall) can't be "
    "seen from the code.",
    "definer_no_path": "A database function in your SQL files runs with its creator's rights and "
    "has no fixed search path: {what}. Add a search path to it in a new migration.",
    "definer_exposed": "A database function in your SQL files runs with its creator's rights, "
    "anyone can call it, and nothing in it asks who is calling: {what}. If you took the right to "
    "run it away in the dashboard, close this.",
    "view_no_invoker": "A view in your SQL files shows rows of a table that row-level security "
    "protects, and the view does not apply those rules: {what}.",
    "policy_user_metadata": "A policy in your SQL files decides access from user_metadata, which "
    "every signed-in user can change for themselves: {what}.",
    "broad_grant": "A grant in your SQL files lets visitors change a table that has no row-level "
    "security: {what}.",
    "role_bypassrls": "Your SQL files give a role the right to skip every row-level security "
    "rule: {what}.",
    "dynamic_sql": "A database function in your SQL files builds a command from its own input "
    "and runs it: {what}.",
}
PASSED = {
    "rls_off": "Every Supabase table in your SQL files has row-level security on",
    "rls_no_policy": "Every Supabase table with row-level security on has a policy in your code",
    "rls_open": "No Supabase policy in your code is open to everyone on a user's rows",
    "service_key_client": "No service_role key in code that reaches the browser",
    "no_auth": "Routes that spend money or reach private data show a login check",
    "webhook_unsigned": "Payment webhooks check their signature",
    "no_rate_limit": "Login routes show a rate limit",
    "definer_no_path": "Every database function with its creator's rights has a fixed search path",
    "definer_exposed": "No database function with its creator's rights is left open to visitors",
    "view_no_invoker": "Views over protected tables apply row-level security",
    "policy_user_metadata": "No policy in your code decides access from data users can edit",
    "broad_grant": "No grant lets visitors change a table without row-level security",
    "role_bypassrls": "No role in your SQL files skips row-level security",
    "dynamic_sql": "Database functions don't build SQL from their own input",
}
_JS_EXTS = (*repo_routes.JS_FILES, ".vue", ".svelte")
_ENV = re.compile(r"(?:^|/)\.env(?:\.[\w.-]+)?$")


@dataclass
class RuleScan:
    findings: list[FindingIn] = field(default_factory=list)
    status: str = ""  # what happened, for the scanners list
    unread: set[str] = field(default_factory=set)  # files left out or not readable

    def keep_open(self, check_id: str, evidence: dict[str, Any] | None) -> bool:
        """Whether an open rule issue this scan didn't report must stay open."""
        return check_id.startswith(PREFIX) and (evidence or {}).get("file") in self.unread


def _wanted(rel: str) -> bool:
    base = rel.rsplit("/", 1)[-1]
    return (
        rel.endswith((*_JS_EXTS, ".py", ".sql"))
        or bool(_ENV.search(rel))
        or base == "package.json"
        or bool(signals.LIMITER_CONFIG_NAMES.search(rel))
    )


def _sql_wanted(rel: str, text: str) -> bool:
    """SQL that talks to Supabase: under a supabase/ folder or naming its roles and helpers."""
    base = rel.rsplit("/", 1)[-1].lower()
    if base in ("seed.sql",):
        return False
    return (
        rel.startswith("supabase/")
        or "/supabase/" in rel
        or bool(sqlpolicy.SUPABASE_SQL.search(text))
    )


@dataclass
class Gathered:
    places: list[Place] = field(default_factory=list)
    units: list[handlers.Unit] = field(default_factory=list)
    sql: list[tuple[str, str]] = field(default_factory=list)
    vite: list[tuple[str, int]] = field(default_factory=list)  # src/ files naming the key
    shared: facts.Facts = field(default_factory=facts.Facts)
    read: int = 0
    unread: set[str] = field(default_factory=set)
    supabase_files: int = 0


def gather(root: Path, include: list[str], exclude: list[str]) -> Gathered:
    out = Gathered()
    for folder, dirs, names in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(names):
            rel = (Path(folder) / name).relative_to(root).as_posix()
            if not (_wanted(rel) and storable(rel) and path_in_scope(rel, include, exclude)):
                continue
            if out.read >= MAX_FILES:
                out.unread.add(rel)
                continue
            text = read_small(root / rel)
            if text is None:
                out.unread.add(rel)
                continue
            out.read += 1
            _dispatch(out, rel, text)
    return out


def _dispatch(out: Gathered, rel: str, text: str) -> None:
    if rel.endswith(".sql"):
        if _sql_wanted(rel, text):
            out.sql.append((rel, text))
        return
    if _ENV.search(rel):
        out.places += browserkeys.env_places(rel, text)
        return
    facts.read_file(out.shared, rel, text)
    if "supabase" in text.lower():
        out.supabase_files += 1
    if rel.endswith(browserkeys.CLIENT_EXTS):
        places, mention = browserkeys.code_places(rel, text)
        out.places += places
        if mention is not None and "/src/" in f"/{rel}":
            out.vite.append((rel, mention))
    if len(out.units) < MAX_UNITS:
        out.units += handlers.units(rel, text)[: MAX_UNITS - len(out.units)]


def _vite_places(got: Gathered) -> list[Place]:
    out = []
    for rel, line in got.vite:
        under = next(
            (r for r in got.shared.vite_roots if rel.startswith(f"{r}/src/" if r else "src/")), None
        )
        place = browserkeys.vite_place(rel, line) if under is not None else None
        if place:
            out.append(place)
    return out


def _finding(kind: str, file: str, places: list[Place], repo: str, sha: str) -> FindingIn:
    check_id = PREFIX + kind
    code = resolve(check_id, "code")
    lines = sorted({p.line for p in places if p.line})
    first = lines[0] if lines else 0
    what = list(dict.fromkeys(p.what for p in places))
    blob = f"https://github.com/{repo}/blob/{sha}/{quote(file)}"
    worst = max((p.severity for p in places), key=lambda s: SEVERITY_RANK[s])
    return FindingIn(
        check_id=check_id,
        category=Category.code,
        severity=worst,
        title=f"{code.name}: {file}" + (f" ({len(what)} places)" if len(what) > 1 else ""),
        # The line numbers live in the evidence, so the issue keeps its identity when lines move.
        location=f"{repo}/{file}#{kind}",
        summary=SUMMARY[kind].format(what="; ".join(what[:MAX_LISTED])),
        evidence={
            "file": file,
            "line": first or None,
            "lines": lines[:MAX_LINES],
            "places": len(what),
            "found": what[:MAX_LISTED],
            "commit": sha[:12],
            "link": f"{blob}#L{first}" if first else blob,
        },
        fix=" ".join(code.preset.steps) if code.preset else "",
    )


def scan(root: Path, repo: str, sha: str, include: list[str], exclude: list[str]) -> RuleScan:
    """Read the repo's SQL, client and route files. A file over the caps or behind a symlink is
    not read: its old issues stay open and nothing is passed."""
    out = RuleScan()
    got = gather(root, include, exclude)
    out.unread = got.unread
    tables = sqlpolicy.read(got.sql)
    funcs = sqlfunctions.read(got.sql)
    access = sqlaccess.read(got.sql)
    route_places, looked = routechecks.check(got.units, got.shared)
    places = [
        *got.places,
        *_vite_places(got),
        *sqlpolicy.places(tables),
        *sqlfunctions.places(funcs),
        *sqlaccess.places(access, tables),
        *route_places,
    ]
    by: dict[tuple[str, str], list[Place]] = {}
    for p in places:
        by.setdefault((p.kind, p.file), []).append(p)
    found = {kind for kind, _ in by}
    out.findings = [
        _finding(kind, file, items, repo, sha) for (kind, file), items in sorted(by.items())
    ]
    seen = {
        "rls_off": bool(tables),
        "rls_no_policy": any(t.rls for t in tables.values()),
        "rls_open": any(t.owned for t in tables.values()),
        "service_key_client": got.supabase_files > 0,
        **sqlfunctions.seen(funcs),
        **sqlaccess.seen(access, tables),
        **{k: v > 0 for k, v in looked.items()},
    }
    if not out.unread:
        out.findings += [
            FindingIn(
                check_id=PREFIX + kind,
                category=Category.code,
                severity=Severity.ok,
                title=PASSED[kind],
                location=repo,
            )
            for kind in KINDS
            if seen[kind] and kind not in found
        ]
    problems = sum(f.severity != Severity.ok for f in out.findings)
    skipped = f", {len(out.unread)} not readable" if out.unread else ""
    out.status = (
        f"ran: {got.read} file{'s' if got.read != 1 else ''}{skipped}, "
        f"{len(tables)} table{'s' if len(tables) != 1 else ''}, "
        f"{len(got.units)} handler{'s' if len(got.units) != 1 else ''}, {problems} found"
    )
    return out
