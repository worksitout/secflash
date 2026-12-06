"""Parses a script into a syntax tree (tree-sitter) and lists what it tells a reverse engineer: the
API calls it makes (fetch, axios-style .get/.post, XMLHttpRequest, $.ajax, WebSocket,
EventSource) with their method, and the routes it declares ({path: "/..."}). Unlike a regex it
follows string building: "https://api.x" + "/orders", `${base}/users/${id}` and one-letter
variables holding a string, so minified names don't hide the URL.
Uses: tree_sitter, tree_sitter_javascript. Used by: worker.jobs.re_exposure (static, script_text).
"""

from functools import lru_cache
from typing import Any

import tree_sitter_javascript
from tree_sitter import Language, Node, Parser

MAX_ITEMS = 200
MAX_PARSE_BYTES = 3_000_000  # a 2.5 MB bundle takes about 3 s; bigger ones are mostly libraries
MAX_URL = 300
MAX_DEPTH = 8
HOLE = "{x}"  # a part of a URL built at run time
HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options", "request"}
STREAMS = {"WebSocket": "WS", "EventSource": "SSE"}
ROUTE_KEYS = {"path", "route"}


@lru_cache(maxsize=1)
def _parser() -> Parser:
    return Parser(Language(tree_sitter_javascript.language()))


def _text(n: Node | None) -> str:
    return n.text.decode("utf-8", "replace") if n is not None and n.text is not None else ""


def _string(n: Node) -> str | None:
    if n.type == "string":
        return "".join(_text(c) for c in n.named_children if c.type != "escape_sequence") or ""
    return None


Consts = dict[str, Node]
_BUILT = {
    "string",
    "template_string",
    "binary_expression",
    "parenthesized_expression",
    "identifier",
}


def _constants(root: Node) -> Consts:
    """Variables set once to a string or a string built from others (var r="https://api.x",
    B=`${r}/v2`). A name set twice is dropped: minified code reuses one-letter names across
    scopes, so a second binding means we can't tell which one a use refers to."""
    seen: dict[str, Node | None] = {}
    stack = [root]
    while stack:
        n = stack.pop()
        if n.type == "variable_declarator":
            name, value = n.child_by_field_name("name"), n.child_by_field_name("value")
            if name is not None and name.type == "identifier":
                key = _text(name)
                ok = value is not None and value.type in _BUILT
                seen[key] = value if ok and key not in seen else None
        stack.extend(n.named_children)
    return {k: v for k, v in seen.items() if v is not None}


def _value(n: Node, consts: Consts, depth: int = 0) -> str:
    """The string an expression builds, with HOLE where it depends on run-time values."""
    if depth > MAX_DEPTH:
        return HOLE
    s = _string(n)
    if s is not None:
        return s
    if n.type == "template_string":
        out = ""
        for c in n.named_children:
            if c.type == "string_fragment":
                out += _text(c)
            elif c.type == "template_substitution" and c.named_children:
                out += _value(c.named_children[0], consts, depth + 1)
        return out
    if n.type == "binary_expression" and _text(n.child_by_field_name("operator")) == "+":
        left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
        if left is not None and right is not None:
            return _value(left, consts, depth + 1) + _value(right, consts, depth + 1)
    if n.type == "parenthesized_expression" and n.named_children:
        return _value(n.named_children[0], consts, depth + 1)
    if n.type == "identifier":
        bound = consts.get(_text(n))
        return _value(bound, consts, depth + 1) if bound is not None else HOLE
    return HOLE


def _urlish(v: str) -> bool:
    bare = v.replace(HOLE, "")
    return (
        v.startswith(("/", "http://", "https://", "ws://", "wss://", HOLE + "/"))
        and len(bare) > 1
        and " " not in bare
    )


def _clean(v: str) -> str:
    while HOLE + HOLE in v:
        v = v.replace(HOLE + HOLE, HOLE)
    return v[:MAX_URL]


def _option(obj: Node | None, key: str, consts: Consts) -> str | None:
    if obj is None or obj.type != "object":
        return None
    for pair in obj.named_children:
        if pair.type == "pair" and _key(pair) == key:
            value = pair.child_by_field_name("value")
            return _value(value, consts) if value is not None else None
    return None


def _key(pair: Node) -> str:
    k = pair.child_by_field_name("key")
    if k is None:
        return ""
    s = _string(k)
    return s if s is not None else _text(k)


def _call(n: Node, consts: Consts) -> tuple[str, str] | None:
    """(method, url) when this call talks to a server."""
    fn = n.child_by_field_name("function")
    args = [
        a for a in (n.child_by_field_name("arguments") or n).named_children if a.type != "comment"
    ]
    if fn is None or not args:
        return None
    name = (
        _text(fn.child_by_field_name("property")) if fn.type == "member_expression" else _text(fn)
    )
    first = _value(args[0], consts)
    if name == "fetch" and _urlish(first):
        method = _option(args[1] if len(args) > 1 else None, "method", consts) or "GET"
        return method.upper() if method != HOLE else "GET", first
    if name.lower() in HTTP_METHODS and _urlish(first):  # axios.get, http.post, client.delete
        return ("GET" if name.lower() == "request" else name.upper()), first
    if name == "open" and len(args) > 1 and first.upper() in {m.upper() for m in HTTP_METHODS}:
        xhr_url = _value(args[1], consts)  # XMLHttpRequest.open("POST", url)
        return (first.upper(), xhr_url) if _urlish(xhr_url) else None
    if name in ("ajax", "request", "axios") or (
        fn.type == "identifier" and args[0].type == "object"
    ):
        url = _option(args[0], "url", consts)  # $.ajax({url, type}) / axios({url, method})
        if url and _urlish(url):
            m = _option(args[0], "method", consts) or _option(args[0], "type", consts) or "GET"
            return (m.upper() if m != HOLE else "GET"), url
    return None


def extract(text: str) -> dict[str, list[Any]]:
    """API calls and routes a script reveals. Parsing never fails: tree-sitter recovers from
    syntax it doesn't know and just reads less."""
    if len(text) > MAX_PARSE_BYTES:
        return {"endpoints": [], "routes": []}
    root = _parser().parse(text.encode("utf-8", "replace")).root_node
    consts = _constants(root)
    endpoints: dict[tuple[str, str], None] = {}
    routes: dict[str, None] = {}
    stack = [root]
    while stack and (len(endpoints) < MAX_ITEMS or len(routes) < MAX_ITEMS):
        n = stack.pop()
        if n.type == "call_expression":
            hit = _call(n, consts)
            if hit:
                endpoints[(hit[0], _clean(hit[1]))] = None
        elif n.type == "new_expression":
            ctor = _text(n.child_by_field_name("constructor"))
            args = n.child_by_field_name("arguments")
            if ctor in STREAMS and args is not None and args.named_children:
                url = _value(args.named_children[0], consts)
                if _urlish(url):
                    endpoints[(STREAMS[ctor], _clean(url))] = None
        elif n.type == "pair" and _key(n) in ROUTE_KEYS:
            value = n.child_by_field_name("value")
            v = _value(value, consts) if value is not None else ""
            if v.startswith("/") and _urlish(v):
                routes[_clean(v)] = None
        stack.extend(reversed(n.named_children))
    return {
        "endpoints": [{"method": m, "url": u} for m, u in list(endpoints)[:MAX_ITEMS]],
        "routes": list(routes)[:MAX_ITEMS],
    }
