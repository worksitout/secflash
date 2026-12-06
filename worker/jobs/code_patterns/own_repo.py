"""What SecFlash's own line rules learn about the whole repo before they read its files one by one:
the PHP session entries some file fills from the request, the names each PHP file sets from the
request outside any function (PHP shares variables across include, so a file that includes it
gets them), the JavaScript class methods that hand one of their parameters on to a file path, an
outgoing address, a command or an XPath query (a controller that calls one with request data is
a path across files: own_cross), the app's own React components that put a prop into the page
as HTML, and whether a package.json asks for js-yaml older than 4 (whose load() builds
functions); a C program's functions that hand a parameter to a shell command or a format
(own_c_cross); and, when a rule asks, a file beside the one it checks (the controller a Phoenix
template pairs with). Files are read as text, never run, and nothing is installed or resolved.
The PHP and Python view readers are here; the JavaScript class reader is in own_repo_js.py and
the React component reader in own_repo_react.py.
Uses: re, json, fnmatch, posixpath, .own_follow (Source, SOURCES), .own_text, .own_repo_js,
.own_repo_react, .own_c_cross.
Used by: worker.jobs.code_patterns.own (run), .own_follow (Source.repo), .own_cross, .own_run.
"""

import json
import posixpath
import re
import time
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path

from worker.jobs.code_patterns import own_c_cross
from worker.jobs.code_patterns.own_follow import SOURCES, Source, pairs
from worker.jobs.code_patterns.own_repo_js import BODY, Call, Reach, _read_class_methods, _settle
from worker.jobs.code_patterns.own_repo_react import (
    _HTML_SINK,
    _REACT,
    MAX_HTML_WRITES,
    _components,
)
from worker.jobs.code_patterns.own_text import close_of

JS_ENDINGS = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts")
C_ENDINGS = (".c", ".cc", ".cpp", ".cxx")  # headers declare; the bodies are in these
MAX_BYTES = 400_000  # a file larger than this is generated or a bundle: not read for the repo
MAX_INCLUDED = 12  # files one include may stand for before it says too little to follow
BUDGET = 60  # seconds for the whole first pass; the line rules' own budget is apart


@dataclass
class Repo:
    php_files: frozenset[str] = frozenset()
    session_keys: frozenset[str] = frozenset()
    php_exports: dict[str, frozenset[str]] = field(default_factory=dict)
    methods: dict[tuple[str, str], tuple[Reach, ...]] = field(default_factory=dict)
    components: dict[str, str] = field(default_factory=dict)  # component -> its HTML prop
    js_yaml_old: bool = False
    # Template name -> (value, view file, line the request comes in on) the view renders it with.
    template_vars: dict[str, list[tuple[str, str, int]]] = field(default_factory=dict)
    templates: frozenset[str] = frozenset()  # the Jinja and Django template files
    root: Path | None = None  # the clone, for a file a rule reads beside the one it checks
    c_program: own_c_cross.Program | None = None  # what C functions hand on across files
    _texts: dict[str, str | None] = field(default_factory=dict)
    _session: re.Pattern[str] | None = None
    _php_sources: re.Pattern[str] | None = None

    def read(self, rel: str, limit: int) -> str | None:
        """A file of the clone that a rule reads beside the one it checks (the controller a
        Phoenix template pairs with), once; None when it is missing, too big, a symlink or
        not inside the clone."""
        if rel in self._texts:
            return self._texts[rel]
        text = None
        root, parts = self.root, rel.split("/")
        if root is not None and ".." not in parts and ".git" not in parts:
            path = root / rel
            try:
                inside = path.resolve().is_relative_to(root.resolve())
                if inside and not path.is_symlink() and path.stat().st_size <= limit:
                    text = path.read_text(encoding="utf-8")
            except (OSError, UnicodeError):
                text = None
        self._texts[rel] = text
        return text

    def php_sources(self) -> re.Pattern[str] | None:
        """PHP's request sources with $_SESSION added, when some file fills a session entry from
        the request (which entries count is checked by session())."""
        if not self.session_keys:
            return None
        if self._php_sources is None:
            self._php_sources = re.compile(SOURCES["php"].pattern + r"|\$_SESSION\b")
        return self._php_sources

    def session(self) -> re.Pattern[str] | None:
        """$_SESSION['key'] for the keys some file fills from the request."""
        if not self.session_keys:
            return None
        if self._session is None:
            keys = "|".join(sorted(re.escape(k) for k in self.session_keys))
            self._session = re.compile(rf"\$_SESSION\s*\[\s*['\"](?:{keys})['\"]\s*\]")
        return self._session

    def php_includes(self, src: Source) -> list[tuple[int, frozenset[str]]]:
        """(where, names) of each include in the file whose files set names from the request."""
        out = []
        for m in _INCLUDE.finditer(src.bare):
            if not src.is_code(m.start()):
                continue
            end = src.statement(m.end())[1]
            names: set[str] = set()
            for rel in self.resolve(src.rel, src.clean[m.end() : end]):
                names |= self.php_exports.get(rel, frozenset())
            if names:
                out.append((m.start(), frozenset(names)))
        return out

    def template_values(self, rel: str) -> dict[str, tuple[str, int]]:
        """The values a view fills from the request when it renders this template file: by the
        name it renders, from a view in the folder above the template's, or from anywhere when
        only one template file has that name."""
        out: dict[str, tuple[str, int]] = {}
        for name, entries in self.template_vars.items():
            if not ("/" + rel).endswith("/" + name):
                continue
            near = [e for e in entries if rel.startswith(posixpath.dirname(e[1]).rstrip("/") + "/")]
            same = [t for t in self.templates if ("/" + t).endswith("/" + name)]
            for value, file, line in near or (entries if len(same) == 1 else []):
                out.setdefault(value, (file, line))
        return out

    def resolve(self, rel: str, expr: str) -> list[str]:
        """The repo's PHP files an include's expression can name: its text parts kept, every
        other part (a constant, a variable, a call) any text. Too few fixed letters, or more
        than MAX_INCLUDED files, says too little."""
        pattern = include_pattern(expr)
        if pattern is None:
            return []
        fixed = pattern.replace("*", "")
        if len(fixed) < 4 or ("/" not in fixed and ".php" not in fixed):
            return []
        base = posixpath.dirname(rel)
        if "*" not in pattern:
            near = posixpath.normpath(posixpath.join(base, pattern))
            if near in self.php_files:
                return [near]
            ends = [f for f in self.php_files if ("/" + f).endswith("/" + pattern.lstrip("/"))]
            return ends if len(ends) == 1 else []
        if pattern.startswith("*"):
            hits = [f for f in self.php_files if fnmatchcase("/" + f, pattern)]
        else:
            full = posixpath.normpath(posixpath.join(base, pattern))
            hits = [f for f in self.php_files if fnmatchcase(f, full)]
        return sorted(hits) if 0 < len(hits) <= MAX_INCLUDED else []


# --- PHP -----------------------------------------------------------------------------------------

_INCLUDE = re.compile(r"(?<![\w$>:\\])(?:include|require)(?:_once)?\b")
_PIECE = re.compile(r"'((?:\\.|[^'\\])*)'|\"((?:\\.|[^\"\\])*)\"")
_PHP_HOLE = re.compile(r"\{\$[^{}]*\}|\$\{[^{}]*\}|\$\w+(?:\[[^\]\n]*\]|->\w+)*")
_JOINS = " \t\r\n.()"


def include_pattern(expr: str) -> str | None:
    """An include's expression as a file name pattern: "vulnerabilities/fi/source/{$x}" after a
    constant is *vulnerabilities/fi/source/*. None when it holds no text at all."""
    parts: list[str] = []
    last = 0
    expr = expr.strip().rstrip(";")
    for m in _PIECE.finditer(expr):
        if expr[last : m.start()].strip(_JOINS):
            parts.append("*")
        if m.group(1) is not None:
            parts.append(m.group(1))
        else:
            parts.append(_PHP_HOLE.sub("*", m.group(2)))
        last = m.end()
    if not parts:
        return None
    if expr[last:].strip(_JOINS):
        parts.append("*")
    pattern = re.sub(r"\*+", "*", "".join(parts))
    return pattern[2:] if pattern.startswith("./") else pattern


_PHP_BODY = re.compile(r"(?<![\w$>])(?:function\b|class\s+\w+[^{;]*\{)")
_PHP_SET = re.compile(r"(?<![\w$>:])(\$\w+)\s*(\.)?=(?![=>])")
_HTML_TEXT = re.compile(r"<\s*/?[a-zA-Z!]")
_SESSION_SET = re.compile(r"\$_SESSION\s*\[\s*(['\"])([\w.-]+)\1\s*\]\s*\.?=(?![=>])")


def _bodies(src: Source) -> list[tuple[int, int]]:
    """Spans of the PHP functions and classes in a file: what is set inside them is theirs."""
    out: list[tuple[int, int]] = []
    for m in _PHP_BODY.finditer(src.bare):
        if out and m.start() < out[-1][1]:
            continue
        if m.group(0).endswith("{"):
            brace = m.end() - 1
        else:
            paren = src.bare.find("(", m.end())
            close = close_of(src.bare, paren) if paren >= 0 else -1
            if close < 0:
                continue
            brace = -1
            for i in range(close + 1, min(len(src.bare), close + 400)):
                if src.bare[i] in "{;":
                    brace = i if src.bare[i] == "{" else -1
                    break
            if brace < 0:
                continue
        end = close_of(src.bare, brace, BODY)
        if end > 0:
            out.append((m.start(), end))
    return out


def _php_exported(src: Source) -> frozenset[str]:
    """The names the file sets from the request outside any function or class: what a file
    that includes it can read."""
    bodies = _bodies(src)
    sets: dict[str, list[re.Match[str]]] = {}
    for m in _PHP_SET.finditer(src.bare):
        if any(a <= m.start() < b for a, b in bodies) or m.group(1) == "$this":
            continue
        sets.setdefault(m.group(1), []).append(m)
    out = set()
    for name, found in sets.items():
        for m in reversed(found[-3:]):
            end = src.statement(m.end())[1]
            if _HTML_TEXT.search(src.clean, m.end(), end):
                break  # a page's HTML the file builds: its own rules read it where it is built
            if src.dirty(m.end(), end):
                out.add(name)
                break
            if not m.group(2):
                break  # the last plain assignment gave it a value of the file's own
    return frozenset(out)


def _session_keys(src: Source) -> set[str]:
    return {
        m.group(2)
        for m in _SESSION_SET.finditer(src.clean)
        if src.is_code(m.start()) and src.dirty(m.end(), src.statement(m.end())[1])
    }


# --- Python views and the templates they render --------------------------------------------------

_PY_RENDER = re.compile(
    r"(?<![\w.])(?:render_template|render|render_to_response|render_to_string|TemplateResponse)"
    r"\s*\("
)
_TEMPLATE_NAME = re.compile(r"\s*(['\"])([\w./-]+\.(?:html?|jinja2?|j2|djhtml))\1\s*")
_KEYWORD = re.compile(r"\s*([A-Za-z_]\w*)\s*=(?!=)")


def _rendered(src: Source) -> list[tuple[str, str, int]]:
    """(template, value, line the request comes in on) for each value a view renders a template
    with that holds request data: Flask's keywords, Django's context dict."""
    out = []
    for call in src.calls(_PY_RENDER):
        rest: list[tuple[int, int]] = []
        name = ""
        for i, (a, b) in enumerate(call.args):
            if m := _TEMPLATE_NAME.fullmatch(src.clean[a:b]):
                name, rest = m.group(2), list(call.args[i + 1 :])
                break
        for a, b in rest if name else []:
            if kw := _KEYWORD.match(src.bare, a, b):
                if origin := src.dirty(kw.end(), b):
                    out.append((name, kw.group(1), origin))
            elif src.bare[a:b].strip().startswith("{"):
                for key, span in pairs(src, (a, b)):
                    if key and (origin := src.dirty(*span)):
                        out.append((name, key, origin))
    return out


# --- the whole repo ------------------------------------------------------------------------------


def _read(root: Path, rel: str) -> str | None:
    path = root / rel
    try:
        if path.stat().st_size > MAX_BYTES:
            return None
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return None


def _yaml_old(root: Path, js: list[str]) -> bool:
    """Whether a package.json at the top or in a folder that holds JavaScript asks for js-yaml
    below 4 (its load() then builds functions and classes from the text)."""
    dirs = {""} | {rel.split("/", 1)[0] for rel in js if "/" in rel}
    for d in sorted(dirs)[:50]:
        text = _read(root, f"{d}/package.json" if d else "package.json")
        if not text:
            continue
        try:
            data = json.loads(text)
        except ValueError:
            continue
        for part in ("dependencies", "devDependencies", "optionalDependencies"):
            deps = data.get(part) if isinstance(data, dict) else None
            spec = deps.get("js-yaml") if isinstance(deps, dict) else None
            if isinstance(spec, str) and re.match(r"\s*[\^~=v]*\s*[0-3](?:\.|$|\s)", spec):
                return True
    return False


def build(root: Path, files: list[str], budget: float = BUDGET) -> Repo:
    """Read the repo's PHP and JavaScript files once for what the line rules need to know
    across files. What is not read within the time budget is simply not known."""
    php = [f for f in files if f.endswith(".php") and not f.endswith(".blade.php")]
    js = [f for f in files if f.endswith(JS_ENDINGS)]
    repo = Repo(php_files=frozenset(php), root=root)
    keys: set[str] = set()
    stop_at = time.monotonic() + budget
    for rel in php:
        if time.monotonic() > stop_at:
            break
        text = _read(root, rel)
        if text is None or "$" not in text:
            continue
        src = Source(rel, "php", text)
        if "$_SESSION" in text:
            keys |= _session_keys(src)
        if names := _php_exported(src):
            repo.php_exports[rel] = names
    repo.session_keys = frozenset(keys)
    direct: dict[tuple[str, str], list[Reach]] = {}
    calls: dict[tuple[str, str], list[Call]] = {}
    for rel in js:
        text = _read(root, rel) if time.monotonic() < stop_at else None
        if text is None:
            continue
        has_class = "class " in text
        # A component file: JSX, or a script that uses React; a library with many HTML writes
        # (jQuery and the like) is no component.
        react = rel.endswith((".jsx", ".tsx")) or _REACT.search(text) is not None
        has_html = react and 0 < len(_HTML_SINK.findall(text)) <= MAX_HTML_WRITES
        if not (has_class or has_html):
            continue
        src = Source(rel, "js", text)
        if has_class:
            _read_class_methods(src, direct, calls)
        if has_html:
            for name, prop in _components(src).items():
                repo.components.setdefault(name, prop)
    repo.methods = _settle(direct, calls)
    repo.js_yaml_old = _yaml_old(root, js)
    from worker.jobs.code_patterns.own_views import language_of as view_language

    c_files = [f for f in files if f.endswith(C_ENDINGS)]
    if len(c_files) > 1:
        texts = ((f, t) for f in c_files if (t := _read(root, f)) is not None)
        repo.c_program = own_c_cross.learn(texts, stop_at)
    repo.templates = frozenset(f for f in files if view_language(f) == "jinja")
    for rel in [f for f in files if f.endswith(".py")] if repo.templates else []:
        text = _read(root, rel) if time.monotonic() < stop_at else None
        if text and _PY_RENDER.search(text):
            for name, value, line in _rendered(Source(rel, "python", text)):
                repo.template_vars.setdefault(name, []).append((value, rel, line))
    return repo
