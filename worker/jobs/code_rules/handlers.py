"""Cuts a source file into route handlers for the route rules. core.repo_routes says which routes a
file declares (method and path); this module finds where each one sits in the text and slices out
its code, so a rule can ask "does this handler check the user?" about that handler alone. Cut by
form: Next.js app-router files per exported method, pages/api and Supabase edge functions whole,
Express/Hono/Fastify calls through their closing bracket, FastAPI and Flask decorators through the
end of the function, and "use server" files whole. Text only: nothing is run or imported. A shape
it can't cut cleanly (unbalanced brackets, a route built at run time) gives no handler: a missed
route is better than a wrong verdict.
Uses: core.repo_routes, worker.jobs.code_rules.signals, re. Used by: worker.jobs.code_rules.
"""

import re
from collections.abc import Iterator
from dataclasses import dataclass

from core import repo_routes
from worker.jobs.code_rules import signals

MAX_UNIT = 30_000

NEXT_APP = re.compile(r"(?:^|/)app/(?:.*/)?route\.(?:js|jsx|ts|tsx|mjs)$")
NEXT_PAGES = re.compile(r"(?:^|/)pages/api(?:/.*)?\.(?:js|jsx|ts|tsx|mjs)$")
EDGE = re.compile(r"(?:^|/)supabase/functions/([^/_][^/]*)/index\.(?:ts|js|mjs)$")
_EXPORT = re.compile(
    rf"export\s+(?:async\s+)?(?:function|const|let)\s+({'|'.join(repo_routes.METHODS)})\b"
)
_JS_CALL = re.compile(
    r"\b(?:app|router|server|routes?|fastify)\.(?:get|post|put|patch|delete|head|options|all)"
    r"\(\s*(['\"`])(/[^'\"`\n$]*)\1"
)
_PY_DECORATOR = re.compile(
    r"^[ \t]*@\w+\.(?:get|post|put|patch|delete|route)\(\s*r?(['\"])([^'\"\n]*)\1", re.M
)
_PY_ROUTER_DEPS = re.compile(r"(?:APIRouter|FastAPI)\((?:[^()]|\([^()]*\))*?dependencies\s*=\s*\[")
_PY_TOP = re.compile(r"^(?![ \t)\]}#@]|\s*$)", re.M)
# A block comment ends at its first `*/`: written so the regex can't try every later one (a
# file that opens with several comments and has no "use server" took minutes).
_USE_SERVER = re.compile(r"""^\s*(?:(?://[^\n]*|/\*(?:[^*]|\*(?!/))*\*/)\s*)*['"]use server['"]""")


@dataclass
class Unit:
    rel: str
    kind: str  # next, pages, edge, express, python, action
    method: str  # GET, POST... or "Any"
    path: str  # "/api/chat"; "action:login/actions.ts" for a server action
    line: int  # 1-based line the handler starts on
    text: str  # the handler's own code
    file_text: str  # the whole file, for what is set up above the handler
    python: bool = False
    auth_covered: bool = False  # a router-level dependency in this file covers the handler


def line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def balanced(text: str, start: int) -> int | None:
    """The index just past the bracket that closes the one at `start`, skipping strings and
    comments; None when it never closes within MAX_UNIT characters."""
    depth, i, end = 0, start, min(len(text), start + MAX_UNIT)
    while i < end:
        c = text[i]
        if c in "'\"`":
            i += 1
            while i < end and text[i] != c:
                i += 2 if text[i] == "\\" else 1
        elif text.startswith("//", i):
            i = text.find("\n", i)
            if i < 0:
                return None
        elif text.startswith("/*", i):
            i = text.find("*/", i)
            if i < 0:
                return None
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return None


def _next_app(rel: str, text: str, routes: list[repo_routes.Route]) -> Iterator[Unit]:
    path = routes[0][1] if routes else "/"
    marks = [(m.start(), m.group(1)) for m in _EXPORT.finditer(text)]
    if not marks:  # `export { handler as POST }`: the handler can't be told from the rest
        yield Unit(rel, "next", "Any", path, 1, text, text)
        return
    for i, (at, method) in enumerate(marks):
        stop = marks[i + 1][0] if i + 1 < len(marks) else len(text)
        yield Unit(rel, "next", method, path, line_of(text, at), text[at:stop], text)


def _express(rel: str, text: str, known: set[str]) -> Iterator[Unit]:
    for m in _JS_CALL.finditer(text):
        path = repo_routes.clean(m.group(2))
        if path not in known:
            continue
        open_at = text.index("(", m.start())
        end = balanced(text, open_at)
        if end is None:
            continue
        verb = m.group(0).split(".")[1].split("(")[0].upper()
        method = "Any" if verb == "ALL" else verb
        yield Unit(
            rel, "express", method, path, line_of(text, m.start()), text[m.start() : end], text
        )


def _python(rel: str, text: str, routes: list[repo_routes.Route]) -> Iterator[Unit]:
    paths = {p for _, p in routes}
    covered = bool(_PY_ROUTER_DEPS.search(text)) and any(
        signals.AUTH.search(text[m.start() : m.start() + 300])
        for m in _PY_ROUTER_DEPS.finditer(text)
    )
    lines = text.split("\n")
    for m in _PY_DECORATOR.finditer(text):
        lit = repo_routes.clean(m.group(2))
        path = next((p for p in sorted(paths) if p.endswith(lit)), lit)
        verb = re.search(r"\.(\w+)\(", m.group(0))
        name = verb.group(1).upper() if verb else "Any"
        method = name if name in repo_routes.METHODS else "Any"
        # The decorator, any decorators under it, the def and its body: up to the next line that
        # starts at column 0 and isn't a continuation of the signature.
        first = line_of(text, m.start()) - 1
        end, seen_def = first + 1, False
        while end < len(lines):
            ln = lines[end]
            if re.match(r"\s*(?:async\s+)?def\s", ln):
                seen_def = True
            elif (
                seen_def
                and ln.strip()
                and not ln[0].isspace()
                and not ln.startswith((")", "]", "}"))
            ):
                break
            end += 1
        unit_text = "\n".join(lines[first:end])
        yield Unit(
            rel,
            "python",
            method,
            path,
            line_of(text, m.start()),
            unit_text[:MAX_UNIT],
            text,
            python=True,
            auth_covered=covered,
        )


def _action(rel: str, text: str) -> Iterator[Unit]:
    if _USE_SERVER.match(text) and signals.LOGIN_ACTION.search(text):
        at = signals.LOGIN_ACTION.search(text)
        line = line_of(text, at.start()) if at else 1
        yield Unit(rel, "action", "POST", f"action:{rel}", line, text, text)


def units(rel: str, text: str) -> list[Unit]:
    """The route handlers in one file."""
    out: list[Unit] = []
    routes = repo_routes.read(rel, text) if repo_routes.wanted(rel) else []
    edge = EDGE.search(rel)
    if edge:
        out.append(Unit(rel, "edge", "POST", f"/functions/v1/{edge.group(1)}", 1, text, text))
    elif NEXT_APP.search(rel):
        out += _next_app(rel, text, routes)
    elif NEXT_PAGES.search(rel):
        path = routes[0][1] if routes else "/api"
        out.append(Unit(rel, "pages", "Any", path, 1, text, text))
    elif rel.endswith(".py"):
        out += _python(rel, text, routes)
    elif routes:
        out += _express(rel, text, {p for _, p in routes})
    if rel.endswith(repo_routes.JS_FILES):
        out += _action(rel, text)
    return out
