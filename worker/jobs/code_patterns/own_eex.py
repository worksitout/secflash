"""SecFlash's own line rules for Phoenix templates (.html.eex, .heex, .leex): output that skips
the template's escaping (raw/1, Phoenix.HTML.raw, a {:safe, ...} tuple). Request data printed
that way is the finding: read in the template itself (@conn.params, @conn.query_params...), or
an assign the controller action or LiveView that renders the template filled from the request
(its params, a pattern on them, a name given from them), read from the controller or LiveView
file Phoenix pairs with the template (page_html/show.html.heex and templates/page/show.html.eex
with controllers/page_controller.ex, search_live.html.heex with search_live.ex). Any other assign
or field printed raw is a note. Written from the Phoenix and Phoenix.HTML docs; none of it comes
from another scanner's rule set. Files are read as text, never run.
Uses: re, posixpath, .own_follow (Found), .own_repo (Repo).
Used by: worker.jobs.code_patterns.own_views.
"""

import posixpath
import re
from typing import TYPE_CHECKING

from worker.jobs.code_patterns.own_follow import Found

if TYPE_CHECKING:
    from worker.jobs.code_patterns.own_repo import Repo

ENDINGS = {".html.eex": "eex", ".heex": "eex", ".leex": "eex"}
MAX_BYTES = 400_000  # a controller larger than this is not read for its assigns

# https://hexdocs.pm/phoenix_html/Phoenix.HTML.html#raw/1 and the {:safe, iodata} tuple.
_RAW = re.compile(
    r"(?<![\w.])(?:Phoenix\.HTML\.)?raw\s*(?:\(\s*|\s+)(?P<v>[^()%}\n]*(?:\([^()\n]*\)[^()%}\n]*)*)"
    r"|\{\s*:safe\s*,\s*(?P<s>[^{}\n]+?)\s*\}"
)
_COMMENT = re.compile(r"<%!--.*?--%>|<%#.*?%>|<!--.*?-->", re.S)
_CONN = re.compile(
    r"@conn\s*\.\s*(?:params|query_params|body_params|path_params|req_headers|query_string"
    r"|request_path)\b|Plug\.Conn\.get_req_header\s*\(\s*@conn"
)
_ASSIGN = re.compile(r"\s*@([a-z_]\w*)")
_VALUE = re.compile(r"\s*(?:@[a-z_]\w*|[a-z_]\w*)(?:\.[a-z_]\w*|\[[^\]\n]*\])*\s*")
# A value named for HTML the app made itself (rendered Markdown, an icon, a form's markup).
_OWN_HTML = re.compile(
    r"(?:^|[._@])(?:\w*_?html|svg|icon\w*|markdown|rendered|sanitized|safe\w*|csrf\w*"
    r"|\w+_(?:path|url))(?:\b|$)"
)


def language_of(rel: str) -> str | None:
    return next((lang for end, lang in ENDINGS.items() if rel.endswith(end)), None)


def _line(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _in_code(text: str, at: int) -> bool:
    """Inside an EEx tag (<%= ... %>) or a HEEx expression ({...})."""
    if text.rfind("<%", 0, at) > text.rfind("%>", 0, at):
        return True
    return text.rfind("{", 0, at) > text.rfind("}", 0, at)


def check(rel: str, text: str, repo: "Repo | None" = None) -> list[Found]:
    """What the Phoenix template rules find in one file's text."""
    if "raw" not in text and ":safe" not in text:
        return []
    text = _COMMENT.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), text)
    filled = assigns_for(rel, repo) if repo is not None else {}
    out: list[Found] = []
    for m in _RAW.finditer(text):
        if not _in_code(text, m.start()):
            continue  # the word in the page's own text
        value = (m.group("v") if m.group("v") is not None else m.group("s")) or ""
        value = value.strip().rstrip(")")
        line = _line(text, m.start())
        if _CONN.search(value):
            out.append(Found("own-ex-xss", line, line))
            continue
        name = _ASSIGN.match(value)
        if name and name.group(1) in filled and _VALUE.fullmatch(value):
            file, origin = filled[name.group(1)]
            out.append(Found("own-ex-xss", line, origin, origin_file=file))
        elif _VALUE.fullmatch(value) and not _OWN_HTML.search(value.strip()):
            out.append(Found("own-ex-xss-value", line))
        # A literal, or a helper's result (Earmark.as_html!(...), a component), is left alone.
    return out


# --- the controller or LiveView that renders a template ------------------------------------------


def _pairs(rel: str) -> list[tuple[str, str]]:
    """(Elixir file, template name) Phoenix renders this template from: the controller of a
    page_html/ or templates/page/ folder (with the template's name), or the LiveView beside it."""
    folder, name = posixpath.split(rel)
    stem = name.split(".", 1)[0]
    out = []
    if name.endswith((".heex", ".leex")) and stem.endswith("_live"):
        out.append((posixpath.join(folder, stem + ".ex"), ""))
    parent, here = posixpath.split(folder)
    if here.endswith("_html"):  # Phoenix 1.7: controllers/page_html/show.html.heex
        out.append((posixpath.join(parent, here[: -len("_html")] + "_controller.ex"), stem))
    grand, templates = posixpath.split(parent)
    if templates == "templates":  # Phoenix 1.6 and older: templates/page/show.html.eex
        out.append((posixpath.join(grand, "controllers", here + "_controller.ex"), stem))
    return out


_DEF = re.compile(r"(?m)^[ \t]*defp?\s+(\w+)\s*\(")
_BOUND = re.compile(r"\"(\w+)\"\s*=>\s*([a-z_]\w*)")
_PARAMS_NAME = re.compile(r"(?:%\{[^}]*\}\s*=\s*)?([a-z_]\w*)\s*$|^\s*([a-z_]\w*)\s*=\s*%\{")
_READ = r"(?:{p}\s*\[|Map\.get\s*\(\s*{p}\b|Map\.fetch!?\s*\(\s*{p}\b|{p}\s*\.\s*[a-z_])"
_CONN_READ = r"\b(?:conn|socket)\s*\.\s*(?:params|query_params|body_params|path_params)\b"
_KEYWORD = re.compile(r"\s*([a-z_]\w*)\s*:\s+")


def _split_args(text: str) -> list[str]:
    out, depth, last = [], 0, 0
    for i, ch in enumerate(text):
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            out.append(text[last:i])
            last = i + 1
    out.append(text[last:])
    return out


def _call_args(text: str, open_at: int) -> list[str]:
    depth = 0
    for i in range(open_at, min(len(text), open_at + 4000)):
        depth += (text[i] in "([{") - (text[i] in ")]}")
        if depth == 0:
            return _split_args(text[open_at + 1 : i])
    return []


def _from_request(value: str, tainted: set[str], params: set[str]) -> bool:
    if re.search(_CONN_READ, value):
        return True
    if any(re.search(rf"(?<![\w.]){re.escape(n)}\b(?!\s*:)", value) for n in tainted):
        return True
    return any(re.search(_READ.format(p=re.escape(p)), value) for p in params)


def _filled(text: str, template: str) -> dict[str, int]:
    """The assigns (name -> line the request comes in on) the actions that render `template`
    ("" for a LiveView: every action) fill from the request."""
    heads = list(_DEF.finditer(text))
    out: dict[str, int] = {}
    for i, head in enumerate(heads):
        body_end = heads[i + 1].start() if i + 1 < len(heads) else len(text)
        args = _call_args(text, head.end() - 1)
        if not args:
            continue
        action = head.group(1)
        # A controller action's params are its second argument; a LiveView's mount and
        # handle_params take them first, handle_event second.
        index = 0 if action in ("mount", "handle_params") else 1
        body = text[head.end() : body_end]
        named_here = f'"{template}' in body or f":{template}" in body
        if template and action != template and not named_here:
            continue
        if len(args) <= index:
            continue
        pattern = args[index]
        head_line = text.count("\n", 0, head.start()) + 1
        tainted = {var for _, var in _BOUND.findall(pattern)}
        named = _PARAMS_NAME.search(pattern)
        params = {g for g in (named.groups() if named else ()) if g and g not in tainted}
        lines = {n: head_line for n in tainted | params}
        # Names given from the request in the body: q = params["q"].
        for m in re.finditer(r"(?m)^[ \t]*([a-z_]\w*)\s*=(?!=)\s*([^\n]+)", body):
            if _from_request(m.group(2), tainted, params):
                tainted.add(m.group(1))
                lines[m.group(1)] = head_line + body.count("\n", 0, m.start())
        calls = [
            (m.group(1), m.end() - 1) for m in re.finditer(r"(?<![\w.])(render|assign)\s*\(", body)
        ]
        for verb, open_at in calls:
            parts = _call_args(body, open_at)
            # assign(socket, :name, value), and |> assign(:name, value) in a pipe.
            atom = next(
                (i for i, p in enumerate(parts[:2]) if re.fullmatch(r"\s*:[a-z_]\w*\s*", p)), -1
            )
            if verb == "assign" and 0 <= atom < len(parts) - 1:
                key, value = parts[atom].strip()[1:], parts[atom + 1]
                if _from_request(value, tainted, params):
                    out.setdefault(key, _origin(value, lines, head_line))
                continue
            for part in parts:
                kw = _KEYWORD.match(part)
                if kw and _from_request(part[kw.end() :], tainted, params):
                    out.setdefault(kw.group(1), _origin(part[kw.end() :], lines, head_line))
    return out


def _origin(value: str, lines: dict[str, int], fallback: int) -> int:
    for name, line in lines.items():
        if re.search(rf"(?<![\w.]){re.escape(name)}\b", value):
            return line
    return fallback


def assigns_for(rel: str, repo: "Repo") -> dict[str, tuple[str, int]]:
    """The assigns the controller or LiveView paired with this template fills from the request:
    name -> (that file, line the request comes in on)."""
    out: dict[str, tuple[str, int]] = {}
    for ex, template in _pairs(rel):
        text = repo.read(ex, MAX_BYTES)
        if not text:
            continue
        for name, line in _filled(text, template).items():
            out.setdefault(name, (ex, line))
    return out
