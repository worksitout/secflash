"""A second look at what Bandit and gosec report, with the file's own code in hand: a hit whose
claim that one file shows to be wrong is dropped (SQL with only bound placeholders, constants or
numbers pasted in, mark_safe on escaped text, a "password" that is an empty string, a status word,
a sentence or a label (plain_words.py), a shell command that is a constant, MD5/DES in NTLM code),
and unsafe behaviour that sits behind one of the app's own settings is renamed to its "-option"
rule (info). An Opengrep redirect in Scala or Swift to a path on the app's own site is dropped too
(refine_redirect.py), and so is a VB.NET hit that starts at a desktop form's text box
(refine_vb.py), an Apex hit the file shows to be safe (refine_apex.py) and a Crystal XSS hit on a
statement a Kemal route does not send (refine_crystal.py). A gosec hit on a line an Opengrep hit
of the same kind was traced through gives way to it (refine_traced.py). What it can't read
or follow stays as the tool reported it. The source is parsed, never run.
Uses: ast, .plain_words, .refine_apex, .refine_crystal, .refine_go, .refine_redirect,
.refine_traced, .refine_vb,
.tools (Hit).
Used by: worker.jobs.code_patterns (scan).
"""

import ast
import re
from collections.abc import Callable, Iterator
from pathlib import Path

from worker.jobs.code_patterns.plain_words import plain_word
from worker.jobs.code_patterns.refine_apex import apex_safe
from worker.jobs.code_patterns.refine_crystal import not_answer
from worker.jobs.code_patterns.refine_go import refine_go
from worker.jobs.code_patterns.refine_redirect import own_site
from worker.jobs.code_patterns.refine_traced import traced_first
from worker.jobs.code_patterns.refine_vb import desktop_box
from worker.jobs.code_patterns.tools import Hit

MAX_DEPTH = 6
NTLM = re.compile(r"ntlm", re.I)
# One of the app's own settings that asks for the unsafe behaviour: SHELL_ENABLED, ignore_tls.
OPT_IN = re.compile(
    r"ignore|insecure|unsafe|skip|verif|valid|tls|ssl|cert|self_?signed|strict|reject|allow|trust"
    r"|enable|shell|command|exec",
    re.I,
)
NOT_SECURITY = re.compile(r"cache|etag|gravatar", re.I)
# The words Bandit takes for a password in the name of an argument (B106, B107).
CREDENTIAL = re.compile(r"pas+wo?r?d|pass(phrase)?|pwd|token|secrete?", re.I)
ENUM_BASE = re.compile(r"(Enum|Choices|Flag)$")
UPPER = re.compile(r"^[A-Z][A-Z0-9_]*$")
NUMBER_CALLS = {"int", "float", "len", "ord", "abs", "round", "bool", "hex", "sum", "min", "max"}
TEXT_METHODS = {"replace", "strip", "lstrip", "rstrip", "lower", "upper", "title", "format"}
# Calls whose output is safe to put in HTML: escaped, URL-encoded or rendered by a template.
ESCAPERS = re.compile(
    r"^(escape\w*|conditional_escape|html_escape|urlencode|quote|quote_plus|format_html\w*"
    r"|json_script|render_to_string|sanitize\w*|clean)$"
)
HTML_MARKERS = {"mark_safe", "Markup", "SafeString", "SafeText"}
REQUEST_DATA = {"GET", "POST", "META", "COOKIES", "FILES", "REQUEST"}
SHELL = {"B602", "B604", "B605"}
TLS = {"B501", "B323", "B507"}
WEAK_CRYPTO = {"B303", "B324", "B304", "B305"}

Leaf = Callable[[ast.expr], bool | None]


def _call_name(node: ast.Call) -> str:
    func = node.func
    return func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")


def _names(node: ast.AST) -> Iterator[str]:
    for n in ast.walk(node):
        if isinstance(n, ast.Name):
            yield n.id
        elif isinstance(n, ast.Attribute):
            yield n.attr


class PyFile:
    """One parsed Python file: who contains what, and what a name can hold."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.tree = ast.parse(text)
        self.parent: dict[ast.AST, ast.AST] = {}
        self.busy: set[str] = set()  # names being followed: x = x.replace(...) ends there
        for node in ast.walk(self.tree):
            for child in ast.iter_child_nodes(node):
                self.parent[child] = node

    def at(self, line: int, kind: type[ast.AST]) -> list[ast.AST]:
        return [
            n
            for n in ast.walk(self.tree)
            if isinstance(n, kind) and getattr(n, "lineno", 0) == line
        ]

    def up(self, node: ast.AST) -> Iterator[ast.AST]:
        while node in self.parent:
            node = self.parent[node]
            yield node

    def function(self, node: ast.AST) -> ast.FunctionDef | ast.AsyncFunctionDef | None:
        for a in self.up(node):
            if isinstance(a, ast.FunctionDef | ast.AsyncFunctionDef):
                return a
        return None

    def values(self, name: ast.Name) -> list[ast.expr] | None:
        """Every expression a variable is given, in its function or else at module level. None
        when that can't be read here: a parameter, an unpacked or imported name, a loop over
        something that isn't a literal list."""
        fn = self.function(name)
        if fn is not None:
            args = fn.args
            every = [*args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg]
            if any(a is not None and a.arg == name.id for a in every):
                return None
        for scope in (fn, self.tree):
            if scope is None:
                continue
            found = self._assigned(scope, name.id, top_only=scope is self.tree)
            if found is None or found:
                return found
        return None

    def _assigned(self, scope: ast.AST, name: str, top_only: bool) -> list[ast.expr] | None:
        out: list[ast.expr] = []
        nodes = ast.iter_child_nodes(scope) if top_only else ast.walk(scope)
        for node in nodes:
            targets: list[ast.expr] = []
            value: ast.expr | None = None
            if isinstance(node, ast.Assign):
                targets, value = node.targets, node.value
            elif isinstance(node, ast.AugAssign | ast.AnnAssign | ast.NamedExpr):
                targets, value = [node.target], node.value
            elif isinstance(node, ast.For | ast.AsyncFor | ast.comprehension):
                if any(n == name for n in _names(node.target)):
                    if not isinstance(node.target, ast.Name):
                        return None
                    if not isinstance(node.iter, ast.Tuple | ast.List):
                        return None
                    out += node.iter.elts
                continue
            elif isinstance(node, ast.withitem) and node.optional_vars is not None:
                if name in _names(node.optional_vars):
                    return None
                continue
            for target in targets:
                if isinstance(target, ast.Name) and target.id == name:
                    if value is not None:
                        out.append(value)
                elif not isinstance(target, ast.Attribute | ast.Subscript) and name in _names(
                    target
                ):
                    return None  # a, b = ...
        return out

    def made_of(self, node: ast.expr | None, leaf: Leaf, depth: int = 0) -> bool:
        """True when everything the value is built from is a constant or a number, or passes
        `leaf` (which may answer for a node, or return None to look inside it)."""
        if node is None or depth > MAX_DEPTH:
            return False
        if isinstance(node, ast.Constant):
            return True
        verdict = leaf(node)
        if verdict is not None:
            return verdict

        def go(n: ast.expr | None) -> bool:
            return self.made_of(n, leaf, depth + 1)

        if isinstance(node, ast.JoinedStr):
            return all(go(v.value) for v in node.values if isinstance(v, ast.FormattedValue))
        if isinstance(node, ast.BinOp):
            if isinstance(node.op, ast.Add | ast.Mod):
                return go(node.left) and go(node.right)
            return True if not isinstance(node.op, ast.Mult) else go(node.left) or go(node.right)
        if isinstance(node, ast.UnaryOp | ast.Compare):
            return True
        if isinstance(node, ast.Tuple | ast.List):
            return all(go(e) for e in node.elts)
        if isinstance(node, ast.IfExp):
            return go(node.body) and go(node.orelse)
        if isinstance(node, ast.BoolOp):
            return all(go(v) for v in node.values)
        if isinstance(node, ast.GeneratorExp | ast.ListComp):
            return go(node.elt)
        if isinstance(node, ast.Name):
            if node.id in self.busy:
                return True  # the name itself, inside one of its own values: the rest decides
            held = self.values(node)
            if held is None:
                return bool(UPPER.match(node.id))
            self.busy.add(node.id)
            try:
                return bool(held) and all(go(v) for v in held)
            finally:
                self.busy.discard(node.id)
        if isinstance(node, ast.Attribute):
            # settings.SITE_NAME: a constant by convention (request.GET and the like are not).
            return bool(UPPER.match(node.attr)) and node.attr not in REQUEST_DATA
        if isinstance(node, ast.Call):
            name = _call_name(node)
            if isinstance(node.func, ast.Name) and name in NUMBER_CALLS:
                return True
            if name == "str" and len(node.args) == 1:
                return go(node.args[0])
            if isinstance(node.func, ast.Attribute):
                if name == "join" and len(node.args) == 1:
                    return go(node.func.value) and go(node.args[0])
                if name in TEXT_METHODS:
                    given = [*node.args, *(k.value for k in node.keywords)]
                    return go(node.func.value) and all(go(a) for a in given)
        return False

    def fixed(self, node: ast.expr | None) -> bool:
        return self.made_of(node, lambda n: None)

    def behind_option(self, node: ast.AST) -> bool:
        """Inside an `if` on one of the app's own settings, or after a guard at the top of the
        function that leaves when the setting is off (if not settings.X: raise / return)."""
        for a in self.up(node):
            if isinstance(a, ast.If | ast.IfExp) and any(OPT_IN.search(n) for n in _names(a.test)):
                return True
        fn = self.function(node)
        for stmt in fn.body if fn else []:
            if stmt.lineno >= getattr(node, "lineno", 0):
                break
            if (
                isinstance(stmt, ast.If)
                and isinstance(stmt.test, ast.UnaryOp)
                and isinstance(stmt.test.op, ast.Not)
                and isinstance(stmt.body[-1], ast.Raise | ast.Return)
                and any(OPT_IN.search(n) for n in _names(stmt.test))
            ):
                return True
        return False

    def names_around(self, node: ast.AST) -> list[str]:
        """The function a value is made in and the names it is assigned to."""
        out: list[str] = []
        for a in self.up(node):
            if isinstance(a, ast.FunctionDef | ast.AsyncFunctionDef):
                out.append(a.name)
            elif isinstance(a, ast.Assign):
                out += [n for t in a.targets for n in _names(t)]
        return out


def _html_safe(src: PyFile, node: ast.expr) -> bool:
    def leaf(n: ast.expr) -> bool | None:
        return True if isinstance(n, ast.Call) and ESCAPERS.match(_call_name(n)) else None

    return src.made_of(node, leaf)


def _enum_member(src: PyFile, node: ast.AST) -> bool:
    """An assignment written straight into the body of an Enum (or Django choices) class."""
    owner = src.parent.get(node)
    return isinstance(owner, ast.ClassDef) and any(
        ENUM_BASE.search(name) for base in owner.bases for name in _names(base)
    )


def _no_password(src: PyFile, line: int) -> bool:
    """B105: every string on the line that sits under a name plainly is no password."""
    pairs: list[tuple[str, str, bool]] = []
    for node in [
        *src.at(line, ast.Assign),
        *src.at(line, ast.AnnAssign),
        *src.at(line, ast.Compare),
    ]:
        if isinstance(node, ast.Compare):
            sides = [node.left, *node.comparators]
        elif isinstance(node, ast.Assign):
            sides = [*node.targets, node.value]
        else:
            assert isinstance(node, ast.AnnAssign)
            sides = [node.target, *([node.value] if node.value else [])]
        texts = [s.value for s in sides if isinstance(s, ast.Constant) and isinstance(s.value, str)]
        named = [s for s in sides if not isinstance(s, ast.Constant)]
        names = []
        for s in named:
            key = s.slice if isinstance(s, ast.Subscript) else None
            if isinstance(key, ast.Constant) and isinstance(key.value, str):
                names.append(key.value)
            else:
                names.append(next(_names(s), ""))
        member = _enum_member(src, node)
        pairs += [(n, t, member) for t in texts for n in names or [""]]
    # A dict literal's entries on the line: {"Password": "Updated."} in an answer.
    for node in ast.walk(src.tree):
        if isinstance(node, ast.Dict):
            pairs += [
                (k.value, v.value, False)
                for k, v in zip(node.keys, node.values, strict=True)
                if isinstance(k, ast.Constant)
                and isinstance(k.value, str)
                and isinstance(v, ast.Constant)
                and isinstance(v.value, str)
                and line in (k.lineno, v.lineno)
            ]
    return bool(pairs) and all(plain_word(n, t, member) for n, t, member in pairs)


def _no_password_argument(src: PyFile, line: int, rule: str) -> bool:
    """B106 and B107: every string given to a password-like argument of the call (or default of
    the function) that covers the line plainly is no password. Bandit names the line of the call
    or of the argument, depending on its version, so both are looked at."""
    pairs: list[tuple[str, ast.expr]] = []
    for node in ast.walk(src.tree):
        first = getattr(node, "lineno", 0)
        if rule == "B106" and isinstance(node, ast.Call):
            if first <= line <= (node.end_lineno or first):
                pairs += [(k.arg, k.value) for k in node.keywords if k.arg]
        elif rule == "B107" and isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            a = node.args
            if first <= line < node.body[0].lineno or first == line:
                named = [*a.posonlyargs, *a.args]
                pairs += zip((x.arg for x in named[-len(a.defaults) :]), a.defaults, strict=False)
                pairs += [(x.arg, d) for x, d in zip(a.kwonlyargs, a.kw_defaults, strict=True) if d]
    found = [
        (name, value.value)
        for name, value in pairs
        if CREDENTIAL.search(name) and isinstance(value, ast.Constant)
        if isinstance(value.value, str)
    ]
    return bool(found) and all(plain_word(name, text) for name, text in found)


def _python(src: PyFile, hit: Hit, path: str) -> Hit | None:
    rule = hit.rule
    calls = [c for c in src.at(hit.line, ast.Call) if isinstance(c, ast.Call)]
    if rule == "B105":
        return None if _no_password(src, hit.line) else hit
    if rule in ("B106", "B107"):
        return None if _no_password_argument(src, hit.line, rule) else hit
    if rule in ("B308", "B703", "B704"):
        marked = [c for c in calls if _call_name(c) in HTML_MARKERS and c.args]
        return None if marked and all(_html_safe(src, c.args[0]) for c in marked) else hit
    if rule == "B608":
        built = [
            n
            for n in ast.walk(src.tree)
            if isinstance(n, ast.JoinedStr | ast.BinOp | ast.Call)
            and n.lineno <= hit.line <= (n.end_lineno or n.lineno)
            and not isinstance(src.parent.get(n), ast.JoinedStr | ast.BinOp)
            and (not isinstance(n, ast.Call) or _call_name(n) == "format")
        ]
        return None if built and all(src.fixed(n) for n in built) else hit
    if rule in WEAK_CRYPTO:
        if NTLM.search(path) or NTLM.search(src.text):
            return None
        around = [n for c in calls for n in src.names_around(c)]
        return None if rule in ("B303", "B324") and any(map(NOT_SECURITY.search, around)) else hit
    if rule in SHELL | TLS:
        if rule in SHELL and calls:
            first = next((c for c in calls if any(k.arg == "shell" for k in c.keywords)), calls[0])
            keys = {k.arg: k.value for k in first.keywords}
            cmd = first.args[0] if first.args else keys.get("args") or keys.get("cmd")
            if src.fixed(cmd):
                return None  # a constant command: nothing from outside can get into it
        if calls and src.behind_option(calls[0]):
            return Hit(hit.tool, f"{rule}-option", hit.file, hit.line, hit.severity, hit.confidence)
    return hit


def refine(root: Path, hits: list[Hit]) -> list[Hit]:
    """The hits that still stand, some renamed. Only Bandit and gosec hits are looked at; ESLint
    does the same inside its rules and Opengrep follows the data itself."""
    parsed: dict[str, PyFile | None] = {}
    out: list[Hit] = []
    go: list[Hit] = []
    texts: dict[str, list[str]] = {}
    vb_texts: dict[str, list[str]] = {}
    cr_texts: dict[str, list[str]] = {}
    for hit in hits:
        if hit.tool == "opengrep" and own_site(root, hit, texts):
            continue  # a redirect to a path on the app's own site
        if hit.tool == "opengrep" and desktop_box(root, hit, vb_texts):
            continue  # a desktop form's text box, not a visitor's
        if hit.tool == "opengrep" and apex_safe(root, hit, texts):
            continue  # an Apex redirect to a record id, a pattern-checked query value
        if hit.tool == "opengrep" and not_answer(root, hit, cr_texts):
            continue  # a Crystal statement that is not the value a Kemal route sends
        if hit.tool == "gosec":
            go.append(hit)
            continue
        if hit.tool != "bandit" or not hit.line:
            out.append(hit)
            continue
        if hit.file not in parsed:
            try:
                parsed[hit.file] = PyFile((root / hit.file).read_text(encoding="utf-8"))
            except (OSError, UnicodeError, SyntaxError, ValueError, RecursionError):
                parsed[hit.file] = None  # can't read it: what the tool said stands
        src = parsed[hit.file]
        try:
            kept = hit if src is None else _python(src, hit, hit.file)
        except (AttributeError, IndexError, KeyError, TypeError, ValueError, RecursionError):
            kept = hit  # code shaped in a way this doesn't expect: what the tool said stands
        if kept is not None:
            out.append(kept)
    return traced_first(out + refine_go(root, go))
