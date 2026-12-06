"""Reads the API routes a repo declares, from file paths and file text only: Next.js route
handlers (app/**/route.*, with the HTTP methods the file exports) and pages/api files, Express and
Fastify route calls, NestJS controllers, FastAPI and Flask decorators, Django urls.py. Nothing
from the repo is run or imported; a route built at run time is simply not seen. Each route is a
method and a path, run-time parts written {name}. A router mounted under a prefix in another file
keeps the path as its own file wrote it.
Uses: re (stdlib only). Used by: worker.jobs.code_routes, tests.
"""

import re
from collections.abc import Iterator

Route = tuple[str, str]  # (method, path); method "Any" when the file doesn't say

METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
JS_FILES = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")
_VERBS = "get|post|put|patch|delete|head|options"
_STR = r"""(?:'([^'\n]*)'|"([^"\n]*)"|`([^`\n$]*)`)"""  # a plain string literal, no ${...}

# Next.js: `export async function GET`, `export const POST =`, `export { GET, POST }`.
_NEXT_EXPORT = re.compile(
    rf"export\s+(?:async\s+)?(?:function|const|let)\s+({'|'.join(METHODS)})\b"
)
_NEXT_EXPORT_LIST = re.compile(r"export\s*\{([^}]*)\}")
_NEXT_APP = re.compile(r"^(?:.*/)?app/(?:(.*)/)?route\.(?:js|jsx|ts|tsx|mjs)$")
_NEXT_PAGES = re.compile(r"^(?:.*/)?pages/(api(?:/.*)?)\.(?:js|jsx|ts|tsx|mjs)$")

# Express and Fastify: app.get('/path', ...). `fastify` is always the server; the shorter names
# count only in a file that names a server framework, so a client's `router.get` isn't read.
_JS_SERVER = re.compile(r"""['"`](?:express|fastify|koa-router|@koa/router|hono|restify)['"`]""")
_JS_CALL = re.compile(rf"\b(app|router|server|routes?|fastify)\.({_VERBS}|all)\(\s*{_STR}")
_FASTIFY_ROUTE = re.compile(
    rf"method\s*:\s*['\"]({_VERBS})['\"]\s*,\s*(?:url|path)\s*:\s*{_STR}", re.IGNORECASE
)

# NestJS: @Controller('users') on the class, @Get(':id') on each handler.
_NEST = re.compile(
    rf"@(Controller|Get|Post|Put|Patch|Delete|Head|Options|All)\(\s*(?:{_STR})?\s*[),]"
)

# FastAPI and Flask: @router.get("/path"), @app.route("/path", methods=[...]).
_PY_WEB = re.compile(r"\b(?:fastapi|flask|starlette|quart|sanic|APIRouter|Blueprint)\b")
_PY_VERB = re.compile(rf"@(\w+)\.({_VERBS})\(\s*{_STR}")
_PY_ROUTE = re.compile(rf"@(\w+)\.route\(\s*{_STR}([^)]*)\)")
_PY_METHODS = re.compile(r"methods\s*=\s*[\[(]([^\])]*)[\])]")
_PY_PREFIX = re.compile(
    rf"(\w+)\s*=\s*(?:APIRouter|Blueprint)\((?:[^)]*?)\b(?:prefix|url_prefix)\s*=\s*{_STR}"
)

# Django: path("users/<int:pk>/", view) in a urls.py. A line that includes another urls module
# is a mount point, not an endpoint.
_DJANGO = re.compile(rf"\b(?:re_)?path\(\s*r?{_STR}\s*,(?!\s*include\()")


def _text(match: re.Match[str], first: int) -> str:
    """The string literal of a match: whichever quote group caught it."""
    return next((g for g in match.groups()[first : first + 3] if g is not None), "")


def clean(path: str) -> str:
    """One shape for every framework's path: a leading slash, no trailing one, run-time parts as
    {name} (Express :id, Flask and Django <int:id>, Next [id] and [...rest])."""
    p = re.sub(r"\(\?P<(\w+)>[^)]*\)", r"{\1}", path)  # Django's re_path named groups
    p = re.sub(r"\{(\w+):[^}]*\}", r"{\1}", p)  # FastAPI's {rest:path}
    p = re.sub(r"\[\[?\.\.\.(\w+)\]?\]", r"{\1}", p)
    p = re.sub(r"\[(\w+)\]", r"{\1}", p)
    p = re.sub(r"<(?:\w+:)?(\w+)>", r"{\1}", p)
    p = re.sub(r":(\w+)(?:\([^)]*\))?\??", r"{\1}", p)
    p = "/" + p.strip().lstrip("^").rstrip("$").strip("/")
    return re.sub(r"/{2,}", "/", p)


def _plain(path: str) -> bool:
    """A path worth listing: nothing left in it but names, slashes and {parts}."""
    return bool(re.fullmatch(r"/[\w\-./~{}]*", path)) and len(path) <= 200


def _next_segments(folder: str) -> str:
    """app/(shop)/api/users/[id] -> /api/users/{id}: route groups and slots aren't in the URL."""
    parts = [s for s in folder.split("/") if s and not (s[0] in "(@" or s.startswith("_"))]
    return clean("/".join(parts))


def _next(rel: str, text: str) -> Iterator[Route]:
    app = _NEXT_APP.match(rel)
    if app is not None:
        found = set(_NEXT_EXPORT.findall(text))
        for names in _NEXT_EXPORT_LIST.findall(text):
            # `export { handler as POST }`: the name after "as" is the one exported.
            found |= {n.split(" as ")[-1].strip() for n in names.split(",")} & set(METHODS)
        path = _next_segments(app.group(1) or "")
        for method in sorted(found, key=METHODS.index) or ["Any"]:
            yield method, path
        return
    pages = _NEXT_PAGES.match(rel)
    if pages is not None:
        yield "Any", clean(re.sub(r"/index$", "", pages.group(1)))


def _js(text: str) -> Iterator[Route]:
    server = _JS_SERVER.search(text) is not None
    for m in _JS_CALL.finditer(text):
        raw = _text(m, 2)
        # app.get('env') reads a setting: a route starts with a slash.
        if raw.startswith("/") and (m.group(1) == "fastify" or server):
            verb = m.group(2).upper()
            yield ("Any" if verb == "ALL" else verb), clean(raw)
    for m in _FASTIFY_ROUTE.finditer(text):
        if _text(m, 1).startswith("/"):
            yield m.group(1).upper(), clean(_text(m, 1))


def _nest(text: str) -> Iterator[Route]:
    if "@Controller" not in text:
        return
    prefix = ""
    for m in _NEST.finditer(text):
        name, value = m.group(1), _text(m, 1)
        if name == "Controller":
            prefix = value
        else:
            yield ("Any" if name == "All" else name.upper()), clean(f"{prefix}/{value}")


def _python(text: str) -> Iterator[Route]:
    if _PY_WEB.search(text) is None:
        return
    prefixes = {m.group(1): _text(m, 1) for m in _PY_PREFIX.finditer(text)}
    for m in _PY_VERB.finditer(text):
        yield m.group(2).upper(), clean(prefixes.get(m.group(1), "") + "/" + _text(m, 2))
    for m in _PY_ROUTE.finditer(text):
        listed = _PY_METHODS.search(m.group(5) or "")
        named = re.findall(r"[A-Za-z]+", listed.group(1)) if listed else ["GET"]
        path = clean(prefixes.get(m.group(1), "") + "/" + _text(m, 1))
        for method in named:
            if method.upper() in METHODS:
                yield method.upper(), path


def _django(text: str) -> Iterator[Route]:
    for m in _DJANGO.finditer(text):
        yield "Any", clean(_text(m, 0))


def wanted(rel: str) -> bool:
    """Whether a repo path is a file routes are read from."""
    return rel.endswith((*JS_FILES, ".py"))


def read(rel: str, text: str) -> list[Route]:
    """The routes one file declares (rel: its repo path), each once, as written order."""
    if rel.endswith(".py"):
        found = _django(text) if rel.rsplit("/", 1)[-1] == "urls.py" else _python(text)
    else:
        found = (r for part in (_next(rel, text), _js(text), _nest(text)) for r in part)
    return list(dict.fromkeys(r for r in found if _plain(r[1])))
