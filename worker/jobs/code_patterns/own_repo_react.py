"""The React component reader of the line rules' first pass over the repo (own_repo.build): the
app's own components whose body puts one of their props into the page as HTML, with that prop's
name (a value given to one is followed by own_cross). Files are read as text, never run.
Uses: re, .own_follow (Source), .own_text, .own_repo_js (_param_rx).
Used by: worker.jobs.code_patterns.own_repo (build).
"""

import re

from worker.jobs.code_patterns.own_follow import Source
from worker.jobs.code_patterns.own_repo_js import _param_rx
from worker.jobs.code_patterns.own_text import close_of

_HTML_SINK = re.compile(
    r"createContextualFragment\s*\(|dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:"
    r"|\.\s*(?:inner|outer)HTML\s*=(?!=)|insertAdjacentHTML\s*\([^,()]*,|document\s*\.\s*write\s*\("
)
_COMPONENT = re.compile(
    r"(?m)^(?:export\s+)?(?:default\s+)?(?:const|let|function)\s+([A-Z][\w$]*)\b"
    r"(?P<rest>[^\n]*)"
)
_REACT = re.compile(r"""from\s+['"](?:react|preact)['"]|require\s*\(\s*['"]react['"]""")
MAX_HTML_WRITES = 20
_DESTRUCTURED = re.compile(r"\(\s*\{([^{}]*)\}")
_PROPS_NAME = re.compile(r"\(\s*([a-z_$][\w$]*)\s*[:,)]")


def _components(src: Source) -> dict[str, str]:
    """Components written in the file whose body puts one of their props into the page as HTML,
    with that prop's name."""
    out: dict[str, str] = {}
    starts = [m for m in _COMPONENT.finditer(src.bare) if src.is_code(m.start())]
    for m in _HTML_SINK.finditer(src.bare):
        owner = [c for c in starts if c.start() < m.start()]
        if not owner:
            continue
        comp = owner[-1]
        head = src.bare[comp.start() : comp.end() + 400]
        props: dict[str, re.Pattern[str]] = {}
        if d := _DESTRUCTURED.search(head):
            for part in d.group(1).split(","):
                name = re.match(r"\s*([A-Za-z_$][\w$]*)", part)
                if name and "..." not in part:
                    props[name.group(1)] = _param_rx(name.group(1))
        elif p := _PROPS_NAME.search(head):
            whole = p.group(1)
            for key in set(re.findall(rf"\b{re.escape(whole)}\s*\.\s*([\w$]+)", src.bare)):
                props[key] = re.compile(rf"\b{re.escape(whole)}\s*\.\s*{re.escape(key)}\b")
        span: tuple[int, int] | None
        if m.group(0).startswith("insertAdjacentHTML"):
            close = close_of(src.bare, src.bare.index("(", m.start()))
            span = (m.end(), close) if close > 0 else None
        elif m.group(0).endswith("("):
            close = close_of(src.bare, m.end() - 1)
            span = (m.end(), close) if close > 0 else None
        elif m.group(0).startswith("dangerously"):
            close = close_of(src.bare, src.bare.index("{", m.start() + 20))
            span = (m.end(), close) if close > 0 else None
        else:
            span = (m.end(), src.statement(m.end())[1])
        if span is None:
            continue
        for prop, rx in props.items():
            src._lookups = 0
            if src.dirty(*span, sources=rx):
                out.setdefault(comp.group(1), prop)
    return out
