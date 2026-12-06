"""SecFlash's own line rules for Grails GSP views (.gsp): output that skips the view's escaping,
and a page script that writes the address bar into the page. Raw output is ${raw(x)},
x.encodeAsRaw() and, when the app sets its GSP codecs to none (grails-app/conf/Config.groovy,
application.groovy or application.yml), every ${x} (expression codec) or <%= x %> (scriptlet
codec). Request data printed that way is the finding: read in the view itself (params,
request.getParameter...) or a model entry the paired controller fills from the request
(views/task/list.gsp with TaskController's list action, or any action that renders
view: "list"); its path starts in the controller. Any other value printed raw on purpose is a
note. Written from the Grails docs (https://docs.grails.org/latest/guide/security.html, "Cross
Site Scripting prevention"); none of it comes from another scanner's rule set. Files are read
as text, never run.
Uses: re, posixpath, .own_follow (Found, Source), .own_text, .own_cross (DOM sources),
.own_repo (Repo). Used by: worker.jobs.code_patterns.own_views.
"""

import posixpath
import re
from typing import TYPE_CHECKING

from worker.jobs.code_patterns.own_follow import Found, Source
from worker.jobs.code_patterns.own_text import blank, close_of

if TYPE_CHECKING:
    from worker.jobs.code_patterns.own_repo import Repo

ENDINGS = {".gsp": "gsp"}
MAX_BYTES = 400_000  # a controller or setting file larger than this is not read
MAX_CONTROLLERS = 4  # files with the paired controller's name

_COMMENT = re.compile(r"<%--.*?--%>|%\{--.*?--\}%", re.S)
_EXPR = re.compile(r"\$\{")
_SCRIPTLET = re.compile(r"<%=(?P<code>.*?)%>", re.S)
_RAW_CALL = re.compile(r"(?<![\w.])raw\s*\(")
_ENCODE_RAW = re.compile(r"\.\s*encodeAsRaw\s*\(\s*\)")
_REQUEST = re.compile(
    # (params: [...] is a tag's named argument, createLink(params: [...]), not the request.)
    r"(?<![\w.$])params\b(?!\s*\.\s*(?:int|long|double|boolean)\s*\()(?!\s*:)"
    r"|(?<![\w.$])request\s*\.\s*(?:getParameter|getHeader|queryString|getQueryString|forwardURI"
    r"|requestURI|getRequestURI|cookies|getCookies)\b"
)
_VALUE = re.compile(r"\s*[a-z_]\w*(?:\??\.[a-z_]\w*|\[[^\]\n]*\])*\s*")
# A value named for HTML the app made itself (rendered Markdown, an icon, a form's markup).
_OWN_HTML = re.compile(
    r"(?i)(?:^|[._])(?:\w*html\w*|svg|icon\w*|markdown|rendered|sanitized|safe\w*|csrf\w*"
    r"|\w*(?:path|url|link)|body)$"
)
_CODEC_NONE = re.compile(
    r"\b(?P<kind>expression|scriptlet)\s*[=:]\s*['\"]?none\b"
    r"|\bgrails\s*\.\s*views\s*\.\s*default\s*\.\s*codec\s*=\s*['\"]none['\"]"
)
_CODEC_ANY = re.compile(r"\b(?P<kind>expression|scriptlet)\s*[=:]\s*['\"]?\w+")


def check(rel: str, text: str, repo: "Repo | None" = None) -> list[Found]:
    text = _COMMENT.sub(lambda m: blank(m.group(0)), text)
    expr_raw, scriptlet_raw = _codecs_off(rel, repo)
    filled = _model(rel, repo) if repo is not None else {}
    out: list[Found] = []
    for start, value, raw in _outputs(text, expr_raw, scriptlet_raw):
        line = text.count("\n", 0, start) + 1
        if _REQUEST.search(value):
            out.append(Found("own-groovy-gsp-xss", line, line))
            continue
        head = re.match(r"\s*([a-z_]\w*)", value)
        if head and head.group(1) in filled:
            file, origin = filled[head.group(1)]
            out.append(Found("own-groovy-gsp-xss", line, origin, origin_file=file))
        elif raw and _VALUE.fullmatch(value) and not _OWN_HTML.search(value.strip()):
            out.append(Found("own-groovy-gsp-xss-value", line))
    out += _dom(rel, text)
    return list({(f.rule, f.line): f for f in out}.values())


def _outputs(text: str, expr_raw: bool, scriptlet_raw: bool) -> list[tuple[int, str, bool]]:
    """(offset, printed code, printed raw on purpose) of each output that skips escaping."""
    out: list[tuple[int, str, bool]] = []
    for m in _EXPR.finditer(text):
        if text[max(0, m.start() - 3) : m.start()].rstrip().endswith(("${'", '${"')):
            continue  # inside a string of an outer ${...}: text shown, not run
        close = close_of(text, m.end() - 1)
        if close < 0:
            continue
        code = text[m.end() : close]
        out += _raw_parts(m.start(), code)
        if expr_raw and not _RAW_CALL.match(code.strip()) and not _in_taglib(text, m.start()):
            out.append((m.start(), code, False))
    for m in _SCRIPTLET.finditer(text):
        code = m.group("code")
        out += _raw_parts(m.start(), code)
        if scriptlet_raw and not _RAW_CALL.match(code.strip()):
            out.append((m.start(), code, False))
    return out


def _in_taglib(text: str, at: int) -> bool:
    """Inside the attributes of a <g:...> tag: the value goes to the tag (g:if's test, g:each's
    in), whose own codec decides what is printed, not the expression codec."""
    tag = text.rfind("<", 0, at)
    return (
        tag >= 0
        and re.match(r"<\w+:", text[tag : tag + 40]) is not None
        and ">" not in (re.sub(r"\$\{[^{}]*\}", "", text[tag:at]))
    )


def _raw_parts(at: int, code: str) -> list[tuple[int, str, bool]]:
    out = []
    # A raw( written inside a string of the expression is text shown on the page, not a call.
    calls = re.sub(r"'[^'\n]*'|\"[^\"\n]*\"", lambda s: blank(s.group(0)), code)
    for m in _RAW_CALL.finditer(calls):
        close = close_of(code, m.end() - 1)
        if close > 0:
            out.append((at, code[m.end() : close], True))
    for m in _ENCODE_RAW.finditer(calls):
        # The receiver: the name and fields right before .encodeAsRaw().
        head = re.search(r"[A-Za-z_][\w.]*\s*$", code[: m.start()])
        if head:
            out.append((at, head.group(0), True))
    return out


# --- the app's GSP codec settings ----------------------------------------------------------------


def _app_root(rel: str) -> str:
    """The folder that holds grails-app/ for a file inside it ("" at the top)."""
    i = ("/" + rel).find("/grails-app/")
    return rel[:i].rstrip("/") if i > 0 else ""


def settings(rel: str, repo: "Repo | None") -> str:
    """The app's GSP settings text (Config.groovy, application.groovy, application.yml)."""
    if repo is None:
        return ""
    root = _app_root(rel)
    texts = []
    for name in ("Config.groovy", "application.groovy", "application.yml"):
        text = repo.read(posixpath.join(root, "grails-app", "conf", name), MAX_BYTES)
        if text:
            texts.append(text)
    return "\n".join(texts)


def _codecs_off(rel: str, repo: "Repo | None") -> tuple[bool, bool]:
    """Whether ${} and <%= %> print raw: their codec set to none, or (no codec named for them)
    the old grails.views.default.codec set to none."""
    text = re.sub(r"(?m)//[^\n]*|#[^\n]*", "", settings(rel, repo))
    named = {m.group("kind") for m in _CODEC_ANY.finditer(text)}
    off = {m.group("kind") or "default" for m in _CODEC_NONE.finditer(text)}
    expr = "expression" in off or ("default" in off and "expression" not in named)
    scriptlet = "scriptlet" in off or ("default" in off and "scriptlet" not in named)
    return expr, scriptlet


# --- the paired controller's model ---------------------------------------------------------------

_ACTION = re.compile(r"(?m)^[ \t]*(?:def|public\s+\w+|\w+)\s+(\w+)\s*(?:\(\s*[^)]*\)\s*\{|=\s*\{)")
_ENTRY = re.compile(r"(?<![\w.])([a-z_]\w*)\s*:\s*")


def _controllers(rel: str, repo: "Repo") -> list[str]:
    """The controller files a view folder pairs with: views/task/x.gsp with TaskController."""
    parts = rel.split("/")
    if "views" not in parts or parts.index("views") + 2 >= len(parts) or repo.root is None:
        return []
    folder = parts[parts.index("views") + 1]
    name = folder[:1].upper() + folder[1:] + "Controller.groovy"
    base = repo.root / _app_root(rel) / "grails-app" / "controllers"
    try:
        found = sorted(p for p in base.rglob(name) if p.is_file())[:MAX_CONTROLLERS]
    except OSError:
        return []
    return [p.relative_to(repo.root).as_posix() for p in found]


def _model(rel: str, repo: "Repo") -> dict[str, tuple[str, int]]:
    """Model entries (name -> (controller file, line the request comes in on)) the actions that
    render this view fill from the request."""
    view = posixpath.basename(rel)[: -len(".gsp")]
    out: dict[str, tuple[str, int]] = {}
    for ctrl in _controllers(rel, repo):
        text = repo.read(ctrl, MAX_BYTES)
        if not text:
            continue
        src = Source(ctrl, "groovy", text)
        heads = list(_ACTION.finditer(src.bare))
        for i, head in enumerate(heads):
            end = heads[i + 1].start() if i + 1 < len(heads) else len(src.bare)
            body_clean = src.clean[head.end() : end]
            renders = re.search(rf"\bview\s*:\s*['\"]{re.escape(view)}['\"]", body_clean)
            if head.group(1) != view and not renders:
                continue
            for m in re.finditer(r"\[", src.bare[head.end() : end]):
                at = head.end() + m.start()
                close = close_of(src.bare, at)
                if close < 0:
                    continue
                for e in _ENTRY.finditer(src.bare, at + 1, close):
                    stop = _entry_end(src.bare, e.end(), close)
                    if origin := src.dirty(e.end(), stop):
                        out.setdefault(e.group(1), (ctrl, origin))
    return out


def _entry_end(bare: str, start: int, close: int) -> int:
    depth = 0
    for i in range(start, close):
        ch = bare[i]
        depth += (ch in "([{") - (ch in ")]}")
        if depth < 0 or (ch == "," and depth == 0):
            return i
    return close


# --- the page's own script -----------------------------------------------------------------------

_SCRIPT = re.compile(r"<script\b(?P<attrs>[^>]*)>(?P<body>.*?)</script\s*>", re.S | re.I)
_TAG = re.compile(r"\$\{[^{}]*\}|<%.*?%>|<g:[^>]*>|</g:[^>]*>", re.S)
_DOM_SINK = re.compile(
    r"document\s*\.\s*write(?:ln)?\s*\(|\.\s*(?:inner|outer)HTML\s*\+?=(?!=)"
    r"|insertAdjacentHTML\s*\([^,()]*,"
    # jQuery's methods that take markup: https://api.jquery.com/html/ and the insertion ones.
    r"|\)\s*\.\s*(?:html|append|prepend|before|after|replaceWith)\s*\("
)


def _dom(rel: str, text: str) -> list[Found]:
    from worker.jobs.code_patterns.own_cross import DOM_CLEAN, DOM_SOURCES

    if "location" not in text and "document.URL" not in text and "referrer" not in text:
        return []
    parts: list[str] = []
    last = 0
    for m in _SCRIPT.finditer(text):
        if re.search(r"\bsrc\s*=", m.group("attrs")):
            continue
        body = _TAG.sub(lambda t: blank(t.group(0)), m.group("body"))
        parts += [blank(text[last : m.start("body")]), body]
        last = m.end("body")
    if not parts:
        return []
    parts.append(blank(text[last:]))
    src = Source(rel, "js", "".join(parts))
    out = []
    for m in _DOM_SINK.finditer(src.bare):
        open_at = src.bare.find("(", m.end() - 1) if m.group(0).endswith("(") else -1
        if open_at >= 0:
            close = close_of(src.bare, open_at)
            span = (open_at + 1, close if close > 0 else m.end())
        else:
            span = (m.end(), src.statement(m.end())[1])
        if origin := src.dirty(*span, DOM_CLEAN, DOM_SOURCES):
            out.append(src.found("own-groovy-gsp-xss-dom", m.start(), origin))
    return out
