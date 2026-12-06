"""The JavaScript class reader of the line rules' first pass over the repo (own_repo.build): which
class methods hand one of their parameters on to a file path, an outgoing address, a command or
an XPath query, directly or through the methods they call (a controller that calls one with
request data is a path across files: own_cross). Files are read as text, never run.
Uses: re, .own_follow (Source), .own_text.
Used by: worker.jobs.code_patterns.own_repo (build, Repo.methods), .own_repo_react, .own_cross.
"""

import re
from dataclasses import dataclass

from worker.jobs.code_patterns.own_follow import Source
from worker.jobs.code_patterns.own_text import close_of, split_top

MAX_STEPS = 6  # calls from a controller down to the dangerous one
ROUNDS = 4  # passes that hand what a method reaches on to the methods that call it
BODY = 200_000  # characters a class or function body may run to


@dataclass(frozen=True)
class Reach:
    """A method's parameter that ends up in a dangerous call."""

    index: int  # which parameter
    kind: str  # path, ssrf, shell, xpath
    steps: tuple[tuple[str, int], ...]  # (file, line) from inside the method down to the call


_JS_CLASS = re.compile(r"(?<![\w$.])class\s+([A-Za-z_$][\w$]*)[^{;=]*\{")
_JS_METHOD = re.compile(
    r"(?m)^[ \t]*(?:(?:public|private|protected|static|async|override)\s+)*"
    r"([A-Za-z_$][\w$]*)\s*(?:<[^<>()]*>)?\s*\("
)
_JS_BODY_START = re.compile(r"\s*(?::[^{;=]{0,200})?\{")
_JS_INJECTED = re.compile(
    r"(?:(?:private|public|protected|readonly)\s+)+([A-Za-z_$][\w$]*)\s*\??\s*:\s*([A-Z][\w$]*)"
)
_JS_FIELD_NEW = re.compile(
    r"(?m)^[ \t]*(?:(?:private|public|protected|readonly|static)\s+)*([A-Za-z_$][\w$]*)\s*"
    r"(?::\s*[\w$.<>\[\]]+\s*)?=\s*new\s+([A-Z][\w$]*)\s*\("
)
_JS_PARAM = re.compile(
    r"\s*(?:@[\w$.]+\s*(?:\((?:[^()]|\([^()]*\))*\))?\s*)*"
    r"(?:(?:private|public|protected|readonly)\s+)*(?:\.\.\.)?([A-Za-z_$][\w$]*)"
)
_NOT_METHOD = {
    "if", "for", "while", "switch", "catch", "return", "function", "constructor", "super",
    "new", "await", "typeof", "with",
}  # fmt: skip
_JS_SINKS = (
    (
        "path",
        re.compile(
            r"(?<![\w$])(?:fs|fsp|fsPromises|fs\s*\.\s*promises)\s*\.\s*(?:readFile|readFileSync"
            r"|writeFile|writeFileSync|appendFile|appendFileSync|createReadStream"
            r"|createWriteStream|unlink|unlinkSync|rm|rmSync|readdir|readdirSync|access"
            r"|accessSync|open|openSync|copyFile|copyFileSync)\s*\("
            r"|(?<![\w$.])(?:readFile|readFileSync|createReadStream|createWriteStream|writeFile"
            r"|writeFileSync)\s*\("
            r"|(?<![\w$])(?:res|response|reply)\s*\.\s*(?:sendFile|download)\s*\("
        ),
    ),
    (
        "ssrf",
        re.compile(
            r"(?<![\w$.])(?:axios|got|fetch|needle)\s*(?:\.\s*(?:get|post|put|patch|delete|head"
            r"|request|stream))?\s*\(|(?<![\w$.])https?\s*\.\s*(?:get|request)\s*\("
            r"|\bhttpService\s*\.\s*(?:get|post|put|patch|delete|head|request)\s*\("
        ),
    ),
    (
        "shell",
        re.compile(
            r"(?<![\w$.])(?:(?:child_process|cp)\s*\.\s*)?(?:exec|execSync|spawn|spawnSync"
            r"|execFile|execFileSync)\s*\("
        ),
    ),
    ("xpath", re.compile(r"(?<![\w$.])xpath\s*\.\s*(?:select1?|evaluate|parse)\s*\(")),
)
_SHELL_USED = re.compile(r"['\"](?:node:)?child_process['\"]")
# A check of the value before the call: a list it must be in, a folder it must stay in.
_JS_GUARD = re.compile(
    r"\.\s*(?:includes|has|test|match)\s*\(|startsWith\s*\(\s*(?!['\"`])|isAbsolute|normalize"
    r"|relative\s*\(|(?i:allow|whitelist|valid|safe)"
)
_THIS_FIELD_CALL = re.compile(r"\bthis\s*\.\s*([\w$]+)\s*\.\s*([\w$]+)\s*\(")
_THIS_CALL = re.compile(r"\bthis\s*\.\s*([\w$]+)\s*\(")
# An address that is written text up to the first "/" after its host (`https://zoom.us/oauth/
# token?code=${code}`): the request can only fill in the path or the query, not pick the server.
_FIXED_HOST = re.compile(r"""\s*[`'"]https?://[^/`'"$\s{}]+/""")


def fixed_host(src: Source, a: int, b: int) -> bool:
    return bool(_FIXED_HOST.match(src.clean, a, b))


@dataclass(frozen=True)
class Method:
    cls: str
    name: str
    params: tuple[str, ...]
    start: int  # the opening brace of its body
    end: int


def fields_of(src: Source, a: int, b: int) -> dict[str, str]:
    """A class's fields whose type is known: injected through the constructor, or made with
    new right where they are declared."""
    out: dict[str, str] = {}
    for m in re.finditer(r"\bconstructor\s*\(", src.bare[a:b]):
        open_at = a + m.end() - 1
        close = close_of(src.bare, open_at)
        for f in _JS_INJECTED.finditer(src.bare, open_at, max(open_at, close)):
            out[f.group(1)] = f.group(2)
    for f in _JS_FIELD_NEW.finditer(src.bare, a, b):
        out.setdefault(f.group(1), f.group(2))
    return out


def classes_of(src: Source) -> list[tuple[str, int, int]]:
    """(name, open brace, close brace) of each class in a JavaScript or TypeScript file."""
    out = []
    for m in _JS_CLASS.finditer(src.bare):
        if not src.is_code(m.start()):
            continue
        end = close_of(src.bare, m.end() - 1, BODY)
        if end > 0:
            out.append((m.group(1), m.end() - 1, end))
    return out


def methods_of(src: Source, cls: str, a: int, b: int) -> list[Method]:
    """The methods written directly in a class body, with their parameters' names."""
    out = []
    pos = a + 1
    while pos < b:
        m = _JS_METHOD.search(src.bare, pos, b)
        if m is None:
            break
        name = m.group(1)
        open_at = m.end() - 1
        close = close_of(src.bare, open_at)
        body = _JS_BODY_START.match(src.bare, close + 1) if close > 0 else None
        if name in _NOT_METHOD or body is None:
            pos = m.end()
            continue
        brace = body.end() - 1
        end = close_of(src.bare, brace, BODY)
        if end < 0:
            break
        params = []
        for pa, pb in split_top(src.bare, open_at + 1, close):
            p = _JS_PARAM.match(src.bare, pa, pb)
            params.append(p.group(1) if p and not src.bare[pa:pb].strip().startswith("{") else "")
        out.append(Method(cls, name, tuple(params), brace, end))
        pos = end + 1
    return out


_IF = re.compile(r"(?<![\w$.])if\s*\(")
_EXITS = re.compile(r"\b(?:throw|return)\b")


def _guarded(src: Source, param: str, a: int, sink: int) -> bool:
    """Whether an `if` between the method's start and the call checks the parameter, and the
    call is inside that if's block or the block leaves the method (if (!ok(x)) throw ...).
    A check whose block the call is not in, of a branch that goes elsewhere, says nothing."""
    names = {param}  # and what is made of it on the way (const full = path.resolve(ROOT, file))
    for d in re.finditer(r"(?:const|let|var)\s+([\w$]+)\s*=([^;\n]*)", src.bare[a:sink]):
        if re.search(rf"(?<![\w$.]){re.escape(param)}(?![\w$])", d.group(2)):
            names.add(d.group(1))
    n = re.compile(rf"(?<![\w$])(?:{'|'.join(re.escape(x) for x in names)})(?![\w$])")
    for m in _IF.finditer(src.bare, a, sink):
        close = close_of(src.bare, m.end() - 1)
        if close < 0 or close > sink:
            continue
        cond = src.clean[m.end() : close]
        if not (n.search(cond) and _JS_GUARD.search(cond)):
            continue
        brace = re.match(r"\s*\{", src.bare[close + 1 : close + 40])
        end = close_of(src.bare, close + 1 + brace.end() - 1, BODY) if brace else -1
        block = (close + 1, end if end > 0 else src.statement(close + 1)[1])
        if block[0] <= sink <= block[1]:
            return True
        if cond.lstrip().startswith("!") and _EXITS.search(src.bare, *block):
            return True
    return False


guarded_by_if = _guarded  # also read by own_web's redirect rule


def _param_rx(param: str) -> re.Pattern[str]:
    return re.compile(rf"(?<![\w$.]){re.escape(param)}(?![\w$])")


Call = tuple[int, tuple[str, str], int, tuple[str, int]]  # (param, target, its arg, step)


Key = tuple[str, str]  # (class, method)


def _read_class_methods(
    src: Source, direct: dict[Key, list[Reach]], calls: dict[Key, list[Call]]
) -> None:
    """What each method of the file's classes hands its parameters to: a dangerous call (direct)
    or another method (calls), for _settle to join up."""
    shell = bool(_SHELL_USED.search(src.clean))
    every = [
        (kind, call)
        for kind, rx in _JS_SINKS
        if kind != "shell" or shell
        for call in src.calls(rx)
        if call.args and not src.bare[slice(*call.args[0])].strip().startswith("{")
    ]
    for cls, a, b in classes_of(src) if every or "this." in src.bare else []:
        fields = fields_of(src, a, b)
        for method in methods_of(src, cls, a, b):
            key = (cls, method.name)
            params = [(i, p) for i, p in enumerate(method.params) if p]
            if not params:
                continue
            sinks = [(k, c) for k, c in every if method.start < c.start < method.end]
            targets = []
            for m in _THIS_FIELD_CALL.finditer(src.bare, method.start, method.end):
                kind_of = fields.get(m.group(1))
                if kind_of:
                    targets.append(((kind_of, m.group(2)), m))
            for m in _THIS_CALL.finditer(src.bare, method.start, method.end):
                targets.append(((cls, m.group(1)), m))
            for i, p in params:
                rx = _param_rx(p)
                for kind, call in sinks:
                    if kind == "ssrf" and fixed_host(src, *call.args[0]):
                        continue
                    src._lookups = 0
                    if src.dirty(*call.args[0], sources=rx) and not _guarded(
                        src, p, method.start, call.start
                    ):
                        step = (src.rel, src.line(call.start))
                        direct.setdefault(key, []).append(Reach(i, kind, (step,)))
                for target, m in targets:
                    open_at = m.end() - 1
                    close = close_of(src.bare, open_at)
                    if close < 0:
                        continue
                    for j, (aa, bb) in enumerate(split_top(src.bare, open_at + 1, close)):
                        src._lookups = 0
                        if src.dirty(aa, bb, sources=rx) and not _guarded(
                            src, p, method.start, m.start()
                        ):
                            step = (src.rel, src.line(m.start()))
                            calls.setdefault(key, []).append((i, target, j, step))


def _settle(
    direct: dict[tuple[str, str], list[Reach]], calls: dict[tuple[str, str], list[Call]]
) -> dict[tuple[str, str], tuple[Reach, ...]]:
    """What each method reaches, also through the methods it calls (a few rounds)."""
    reach = {key: list(found) for key, found in direct.items()}
    for _ in range(ROUNDS):
        changed = False
        for key, todo in calls.items():
            have = {(r.index, r.kind) for r in reach.get(key, [])}
            for i, target, j, step in todo:
                for r in list(reach.get(target, [])):
                    if r.index != j or (i, r.kind) in have or len(r.steps) >= MAX_STEPS:
                        continue
                    reach.setdefault(key, []).append(Reach(i, r.kind, (step, *r.steps)))
                    have.add((i, r.kind))
                    changed = True
        if not changed:
            break
    return {key: tuple(found) for key, found in reach.items()}
