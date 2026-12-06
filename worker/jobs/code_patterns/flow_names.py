"""Names on a data path: what a request source reads (a parameter, field or key such as q,
password, file or returnUrl) and the route it comes in through (/api/login), picked out of the
code a tool hands over beside a place (Opengrep's trace `content`, the line our own rules followed
the data from) or out of the source file's path (a Next.js route file). Only names are kept, each
checked against a strict pattern: never a line of code, a value or other text. Anything that
doesn't pass is dropped, and nothing here can fail a scan.
Uses: re. Used by: worker.jobs.code_patterns (flow, own).
"""

import re

MAX_NAMES = 3
MAX_NAME = 40
MAX_ROUTE = 80
MAX_TEXT = 400  # characters of code looked at; the rest is never read
WINDOW = 40  # lines above a source in which its route is looked for

NAME = re.compile(rf"[A-Za-z_][A-Za-z0-9_]{{0,{MAX_NAME - 1}}}", re.A)
ROUTE = re.compile(rf"/[A-Za-z0-9_\-./{{}}\[\]:<>*]{{0,{MAX_ROUTE - 1}}}", re.A)

# The request object and the collections on it, lower case: a name is what is read out of them.
REQUEST_OBJECTS = frozenset({"request", "req", "_req", "_request", "httprequest", "ctx", "conn"})
COLLECTIONS = frozenset(
    {
        "query", "body", "params", "param", "form", "args", "values", "json", "data", "files",
        "file", "cookies", "headers", "query_params", "path_params", "body_params", "view_args",
        "match_info", "routevalues", "querystring", "searchparams", "signedcookies", "formdata",
        "query_parameters", "request_parameters", "_get", "_post", "_request", "_cookie",
        "_files", "_server",
    }
)  # fmt: skip
# Calls that read one value out of the request by its name: the first argument is the name.
GETTERS = frozenset(
    {
        "get", "getlist", "getall", "get_all", "param", "input", "query", "post", "cookie",
        "header", "string", "request", "fetch", "require", "permit", "dig", "trygetvalue",
        "getparameter", "getparametervalues", "getheader", "get_argument", "get_arguments",
        "get_query_argument", "get_body_argument", "getvalue",
    }
)  # fmt: skip
# Variable names that say nothing about what was read: never kept as a name.
VAGUE = frozenset(
    {
        "request", "req", "_req", "_request", "res", "response", "params", "param", "query",
        "body", "headers", "cookies", "files", "form", "args", "kwargs", "conn", "ctx", "context",
        "self", "this", "searchparams", "formdata", "data", "json", "payload", "input", "event",
        "e", "r", "value", "val", "v", "x", "y", "tmp", "temp", "result", "s", "str", "string",
        "text", "item", "obj", "o", "arg", "a", "b", "i", "it", "raw", "out", "ret", "opts",
        "options", "_get", "_post", "_cookie", "_files", "_server",
    }
)  # fmt: skip
# Types an extractor can be declared with that say nothing about what is read (Path<u32>).
PLAIN_TYPES = frozenset(
    {
        "i8", "i16", "i32", "i64", "i128", "isize", "u8", "u16", "u32", "u64", "u128", "usize",
        "f32", "f64", "bool", "char", "string", "str", "uuid", "value", "hashmap", "btreemap",
        "vec", "bytes", "option",
    }
)  # fmt: skip

_WORD = re.compile(r"\$?[A-Za-z_]\w*", re.A)
_SEP = re.compile(r"\s*(\?\.|\.|->|::)\s*")
_SUB = re.compile(r"\s*\[([^\[\]]{0,120})\]")
_CALL = re.compile(r"\s*\(([^()]{0,200})\)")
_OPEN = re.compile(r"\s*\(")
_LITERAL = re.compile(r"""\s*(?:(['"])([^'"\\\n]{1,80})\1|:([A-Za-z_]\w*))\s*(?:,|$)""", re.A)
# Rust: Query(p): Query<Search>, web::Json(form): web::Json<LoginForm>.
_UNPACKED = re.compile(
    r"(?:\w+::)*\w+\s*\(\s*(?:mut\s+)?([A-Za-z_]\w*)\s*\)\s*:\s*(?:\w+::)*\w+\s*<\s*(?:\w+::)*"
    r"([A-Za-z_]\w*)",
    re.A,
)
# q: str = Query(None), id: String, form: Form<Login>
_TYPED = re.compile(r"(?:mut\s+)?([A-Za-z_]\w*)\s*:(?!:)", re.A)
# Java and C#: @RequestParam String q, [FromQuery] string returnUrl, final String name
_DECLARED = re.compile(
    r"(?:@\w+(?:\s*\([^()]{0,80}\))?\s+|\[\w+(?:\s*\([^()]{0,80}\))?\]\s*)*(?:final\s+)?"
    r"[A-Za-z_][\w.]*(?:\s*<[^<>]{0,40}>)?(?:\[\])?\??\s+\$?([A-Za-z_]\w*)",
    re.A,
)
# Elixir: %{"id" => id, "q" => q}
_MAP_KEY = re.compile(r"""["']([A-Za-z_]\w*)["']\s*=>""", re.A)
_DESTRUCTURED = re.compile(r"\{([^{}]{0,200})\}", re.A)


def _norm(word: str) -> str:
    return word.lstrip("$").lower()


def _name(text: str | None) -> str | None:
    return text if text and NAME.fullmatch(text) else None


def _keep(names: list[str]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(n for n in names if NAME.fullmatch(n)))[:MAX_NAMES]


def _literal(inner: str) -> str | None:
    """The first argument or the key when it is a quoted name or a Ruby symbol, else None."""
    m = _LITERAL.match(inner)
    return _name(m.group(2) or m.group(3)) if m else None


def keyed(text: str, start: int = 0) -> tuple[str, ...]:
    """The keys read along the chain of reads that starts at `start`: request.form["host"],
    req.query.q, params[:id], $_GET['page'], Request.Query["returnUrl"],
    $request->input('email'), request.args.get("q", "x") (only the first argument). A bare
    collection (request.form) reads nothing by name."""
    s = text[start : start + MAX_TEXT]
    first = _WORD.match(s)
    if not first:
        return ()
    prev, pos = first.group(0), first.end()
    out: list[str] = []
    while pos < len(s) and len(out) < MAX_NAMES:
        if sep := _SEP.match(s, pos):
            word = _WORD.match(s, sep.end())
            if not word:
                break
            pos, name = word.end(), word.group(0)
            if not _OPEN.match(s, pos):
                after_object = sep.group(1) == "->" and _norm(prev) in REQUEST_OBJECTS
                if _norm(prev) in COLLECTIONS or (after_object and _norm(name) not in COLLECTIONS):
                    out.append(name.lstrip("$"))  # Laravel's $request->email reads email
            prev = name
        elif sub := _SUB.match(s, pos):
            key = _literal(sub.group(1))
            if key:
                out.append(key)
            prev, pos = key or "", sub.end()
        elif call := _CALL.match(s, pos):
            if _norm(prev) in GETTERS and (key := _literal(call.group(1))):
                out.append(key)
            prev, pos = "", call.end()
        else:
            break
    return _keep(out)


def declared(text: str) -> tuple[str, ...]:
    """The name a source that is itself a declaration gives: a handler's parameter (q,
    q: str = Query(None), @RequestParam String q, [FromQuery] string returnUrl, $name), an
    extractor unpacked where it is declared (Query(p): Query<Search> gives Search, or p when the
    type is a plain one), a map pattern's keys (%{"id" => id}) or a destructuring ({ q, page })."""
    s = text[:MAX_TEXT].strip()
    if m := _UNPACKED.match(s):
        kind, binding = m.group(2), m.group(1)
        pick = binding if kind.lower() in PLAIN_TYPES else kind
        return _keep([pick]) if pick.lower() not in VAGUE else ()
    if keys := _MAP_KEY.findall(s):
        return _keep(keys)
    if (m := _DESTRUCTURED.fullmatch(s)) and (names := _bare_list(m.group(1))):
        return names
    for rx in (_TYPED, _DECLARED):
        if (m := rx.match(s)) and (rx is _TYPED or m.end() == len(s)):
            name = m.group(1)
            return (name,) if name.lower() not in VAGUE and NAME.fullmatch(name) else ()
    bare = s.lstrip("$")
    return (bare,) if NAME.fullmatch(bare) and bare.lower() not in VAGUE else ()


def _bare_list(inner: str) -> tuple[str, ...]:
    """{ q, page: p, sort = 'asc' }: the names it takes out (q, page, sort), none vague."""
    names = []
    for part in inner.split(","):
        name = re.match(r"\s*([A-Za-z_]\w*)", part, re.A)
        if name and name.group(1).lower() not in VAGUE:
            names.append(name.group(1))
    return _keep(names)


def source_names(content: object) -> tuple[str, ...]:
    """What a source reads, from the code a tool gives for it: the keys it reads, else the name
    it declares."""
    if not isinstance(content, str):
        return ()
    return keyed(content) or declared(content)


def step_names(content: object) -> tuple[str, ...]:
    """The variable the data lands in right after its source (host, or { q, page }), when the
    step's code is only that: never a longer piece of code."""
    if not isinstance(content, str) or len(content) > MAX_TEXT:
        return ()
    s = content.strip()
    if m := _DESTRUCTURED.fullmatch(s):
        return _bare_list(m.group(1))
    bare = s.lstrip("$")
    return (bare,) if NAME.fullmatch(bare) and bare.lower() not in VAGUE else ()


def assigned(line: str) -> tuple[str, ...]:
    """The variable a line assigns to: host = ..., const { q } = ..., $page = ...; else ()."""
    s = line[:MAX_TEXT]
    m = re.match(r"\s*(?:const|let|var|val|my)\s*\{([^{}=]{0,200})\}\s*=(?![=>])", s, re.A)
    if m:
        return _bare_list(m.group(1))
    m = re.match(
        r"\s*(?:(?:const|let|var|val|my|final|String|string)\s+)?\$?([A-Za-z_]\w*)\s*"
        r"(?::[^=\n]{0,40})?=(?![=>~])",
        s,
        re.A,
    )
    name = m.group(1) if m else ""
    return (name,) if name and name.lower() not in VAGUE and NAME.fullmatch(name) else ()


# --- routes ---------------------------------------------------------------------------------------

_NEXT_APP = re.compile(r"(?:^|/)app/((?:[^/]+/)*)route\.(?:js|jsx|ts|tsx|mjs)$")
_NEXT_PAGES = re.compile(r"(?:^|/)pages/(api(?:/[^/]+)*?)(?:/index)?\.(?:js|jsx|ts|tsx)$")
_SVELTE = re.compile(r"(?:^|/)src/routes/((?:[^/]+/)*)\+(?:page\.)?server\.(?:js|ts)$")
_NUXT = re.compile(
    r"(?:^|/)server/(api|routes)/((?:[^/]+/)*[^/.]+?)(?:/index)?(?:\.(?:get|post|put|patch|delete))?"
    r"\.(?:js|ts)$"
)


def _route(text: str) -> str:
    text = re.sub(r"/{2,}", "/", text)
    if len(text) > 1:
        text = text.rstrip("/")
    return text if ROUTE.fullmatch(text) else ""


def _segments(folders: str) -> str:
    """A file-based router's folders as a path, without (group) folders and @slots."""
    parts = [p for p in folders.split("/") if p and not p.startswith(("(", "@"))]
    return "/" + "/".join(parts)


def route_of_file(path: object) -> str:
    """The route a file-based router serves a file at: Next.js (app/**/route.ts,
    pages/api/**), SvelteKit (src/routes/**/+server.ts) and Nuxt (server/api/**); "" for any
    other file."""
    if not isinstance(path, str) or len(path) > 400:
        return ""
    p = path.replace("\\", "/")
    if m := _NEXT_APP.search(p):
        return _route(_segments(m.group(1)))
    if m := _NEXT_PAGES.search(p):
        return _route("/" + m.group(1))
    if m := _SVELTE.search(p):
        return _route(_segments(m.group(1)))
    if m := _NUXT.search(p):
        prefix = "/api/" if m.group(1) == "api" else "/"
        name = m.group(2)
        return _route(prefix + ("" if name == "index" else name))
    return ""


_PY_DEF = re.compile(r"([ \t]*)(?:async\s+)?def\s+\w+")
# Routes on the app object itself: a router's or a blueprint's are relative to where it is mounted.
_PY_ROUTE = re.compile(
    r"\s*@app\.(?:route|get|post|put|patch|delete|api_route)\s*\(\s*(?:path\s*=\s*)?"
    r"['\"](/[^'\"]*)['\"]"
)
_JS_ROUTE = re.compile(
    r"\s*(?:app|server|fastify)\s*\.\s*(?:get|post|put|patch|delete|all)\s*\(\s*"
    r"(['\"`])(/[^'\"`]*)\1"
)
_JS_TOP = re.compile(r"(?:\}|\)|function\b|export\b|const\b|let\b|var\b|class\b|module\.)")
_JVM_ROUTE = re.compile(
    r"\s*@(?:Get|Post|Put|Delete|Patch|Request)Mapping\s*\(\s*(?:(?:value|path)\s*=\s*)?\{?\s*"
    r"\"(/[^\"]*)\""
)
_JVM_CLASS_MAPPING = re.compile(r"@RequestMapping\b[^\n]*\n(?:\s*@[^\n]*\n)*[^\n]*\bclass\b")
_JVM_METHOD = re.compile(
    r"\s*(?:(?:public|private|protected|static|final|suspend|override)\s+)*"
    r"(?:fun\s+\w+|[\w<>\[\],.? ]+\s+\w+)\s*\("
)
_NOT_METHOD = ("return", "if", "for", "while", "throw", "new", "else", "catch", "switch", "try")


def _python_route(lines: list[str], line: int) -> str:
    """The route decorator of the function the line is in (the def on the line itself, or the
    nearest one above that is indented less)."""
    here = lines[line - 1]
    indent = len(here.expandtabs(4)) - len(here.lstrip())
    for n in range(line, max(0, line - WINDOW), -1):
        m = _PY_DEF.match(lines[n - 1])
        if not m or (n != line and len(m.group(1).expandtabs(4)) >= indent):
            continue
        above = n - 1
        while above >= 1 and lines[above - 1].lstrip().startswith("@"):
            if route := _PY_ROUTE.match(lines[above - 1]):
                return route.group(1)
            above -= 1
        return ""
    return ""


def _js_route(lines: list[str], line: int) -> str:
    """The nearest app.get('/x', ...) above, unless a new top-level statement starts between."""
    for n in range(line, max(0, line - WINDOW), -1):
        text = lines[n - 1]
        if m := _JS_ROUTE.match(text):
            return m.group(2)
        if n != line and text[:1] not in (" ", "\t", "") and _JS_TOP.match(text):
            return ""
    return ""


def _jvm_route(lines: list[str], line: int) -> str:
    """The nearest @GetMapping("/x") above, unless another method starts between."""
    methods = 0
    for n in range(line, max(0, line - WINDOW), -1):
        text = lines[n - 1]
        if m := _JVM_ROUTE.match(text):
            return m.group(1) if methods <= 1 else ""
        if _JVM_METHOD.match(text) and not text.lstrip().startswith(_NOT_METHOD):
            methods += 1
    return ""


def route_above(text: str, line: int, lang: str) -> str:
    """The route declared for the handler a source line is in, read from the framework's own
    declaration just above it: Flask and FastAPI decorators and Express and Fastify routes on
    the app object itself, Spring's mapping annotations. "" when there is none, or when the file
    has a class-wide @RequestMapping the route would need."""
    lines = text.splitlines()
    if not 1 <= line <= len(lines):
        return ""
    if lang == "python":
        route = _python_route(lines, line)
    elif lang == "js":
        route = _js_route(lines, line)
    elif lang in ("java", "kotlin"):
        route = "" if _JVM_CLASS_MAPPING.search(text) else _jvm_route(lines, line)
    else:
        route = ""
    return _route(route) if route else ""
