"""C and C++ paths across files, for own_c.py: a program's function that hands one of its
parameters (or what it reads through it: `*dataPtr`, `dataArray[2]`, `myStruct.field`,
`dataList.back()`) to a shell command or as a printf-style format, a variable of the program read
into one, and a function that returns text read from outside or writes it into a parameter; then
a call in another file that hands such a parameter text from outside (read with recv/fgets, or
other text pasted in, as own_c_flow follows it), also through the functions in between and a
function pointer, and a C++ method called on an object made in the calling function
(`Base& obj = Derived(); obj.action(data);` reaches `Derived::action`). The place is the dangerous
call; the flow starts at the call in the other file.
A static function is known only to its own file, a function in a C++ namespace only by that
namespace. Read as text, never compiled.
Uses: re, time, dataclasses, .own_follow (Source, Found), .own_c_flow, .own_text, .own_script_lang,
.own_c (sink_names, lazily). Used by: .own_repo (learn, first pass), .own_c (cross, second pass),
.own_c_flow (Origins: returns, fills).
"""

import re
import time
from collections.abc import Iterator
from dataclasses import dataclass, field

from worker.jobs.code_patterns.own_c_flow import (
    _HEADER,
    _KEYWORDS,
    Origins,
    args_at,
    function_at,
    params,
    plain_name,
)
from worker.jobs.code_patterns.own_follow import Found, Source
from worker.jobs.code_patterns.own_script_lang import left_alone
from worker.jobs.code_patterns.own_text import close_of

ROUNDS = 6  # functions in between a call and the dangerous call, at most
MAX_SINKS = 20  # places one parameter may stand for before it says too little to follow
_CALL = re.compile(r"(?<![\w.>:])([A-Za-z_]\w*)\s*\(")
_POINTER = re.compile(r"\(\s*\*\s*([A-Za-z_]\w*)\s*\)\s*\([^()]*\)\s*=\s*([A-Za-z_]\w*)\s*;")
_NAMESPACE = re.compile(r"\bnamespace\s+([A-Za-z_]\w*)\s*\{")
_READS = re.compile(r"\b(?:recv|recvfrom|read|SSL_read|fgets|fgetws|fread|scanf|fscanf|getenv|gets"
                    r"|strn?cat|wcsn?cat|sprintf|snprintf|cin)\b")  # fmt: skip
# What a variable is set from, with what is read through it: a cast, *p, p[2], s.f, s->f, and a
# C++ container's element (list.back(), v.at(1)).
_THROUGH = re.compile(
    r"\(?\s*(?:\(\s*[\w\s*]+\)\s*)?\*?\s*\(?\s*([A-Za-z_]\w*)\s*\)?"
    r"(?:\s*(?:\.|->)\s*\w+|\s*\[[^\]]*\]|\s*\.\s*(?:back|front|at)\s*\([^()]*\))?\s*\)?"
)


@dataclass(frozen=True)
class Sink:
    index: int  # which parameter carries the text (-1 for a variable of the program)
    rule: str
    file: str
    line: int


@dataclass
class Program:
    """What the first pass learnt about a C program's files. Functions are keyed by name,
    `ns::name` inside a C++ namespace, `file::name` when static."""

    sinks: dict[str, set[Sink]] = field(default_factory=dict)  # function -> sinks
    variables: dict[str, set[Sink]] = field(default_factory=dict)  # global variable -> sinks
    edges: set[tuple[str, int, str, int]] = field(default_factory=set)  # f's i -> g's j
    # By plain name, only when every function of that name does it (own_c_flow asks by name):
    returns: set[str] = field(default_factory=set)  # returns text from outside
    fills: dict[str, set[int]] = field(default_factory=dict)  # writes it into these parameters
    _seen: dict[str, list[tuple[bool, frozenset[int]]]] = field(default_factory=dict)


class _Scope:
    """How one file names its functions: static ones, and the C++ namespaces around them."""

    def __init__(self, src: Source) -> None:
        self.rel = src.rel
        self.statics = set(
            re.findall(
                r"(?m)^[ \t]*(?:inline\s+)?static\b[^;{}()=]*?\b([A-Za-z_]\w*)\s*\(", src.bare
            )
        )
        self.spaces = []
        for m in _NAMESPACE.finditer(src.bare):
            end = close_of(src.bare, m.end() - 1, limit=len(src.bare))
            if end > 0:
                self.spaces.append((m.group(1), m.end(), end))

    def keys(self, name: str, at: int) -> list[str]:
        """The names a function called or defined at `at` may have in the program, best first."""
        if name in self.statics:
            return [f"{self.rel}::{name}"]
        inside = [ns for ns, a, b in self.spaces if a <= at < b]
        return [f"{ns}::{name}" for ns in reversed(inside)] + [name]


def _global(src: Source, name: str) -> bool:
    """A variable of the program: declared extern, or at the top level of the file."""
    n = re.escape(name)
    rx = (
        rf"(?m)^(?:extern\b[^;(){{}}]*|[A-Za-z_][^;(){{}}=]*)\b{n}\s*"
        r"(?:\[[^\]]*\]\s*)?(?:=[^;]*)?;"
    )
    return re.search(rx, src.bare) is not None


def carrier(origins: Origins, name: str, at: int, depth: int = 3) -> tuple[str, int] | None:
    """(function, parameter index) the variable's text comes in through at `at`, or (its name,
    -1) for a variable of the program, or None: the parameter itself, or a variable set from
    what is read through it (`char *data = *dataPtr;`, `data = dataArray[2];`)."""
    src = origins.src
    fn = function_at(src, at)
    if fn is None:
        return None
    fname, names, body, _ = fn
    if name in names:
        return fname, names.index(name)
    if depth <= 0:
        return None
    sets = list(re.finditer(rf"(?<![\w.>\[]){re.escape(name)}\s*=(?!=)\s*([^;,]+)[;,]",
                            src.bare[body:at]))  # fmt: skip
    if not sets:
        declared = rf"(?:\w|\*|&)\s*(?<![\w.>]){re.escape(name)}\s*(?:\[[^\]]*\])?\s*(?:=|;|,)"
        if not re.search(declared, src.bare[body:at]) and _global(src, name):
            return name, -1
        return None
    value = sets[-1].group(1).strip()
    base = _THROUGH.fullmatch(value)
    if base is None:
        return None
    other = base.group(1)
    if other in names:
        return fname, names.index(other)
    if other != name and not re.search(rf"\b{re.escape(other)}\s*\((?!\s*\))", value):
        return carrier(origins, other, body + sets[-1].start(), depth - 1)
    return None


def _method_at(src: Source, at: int) -> str | None:
    """`Class::method` when `at` is in a C++ method defined outside its class, else None."""
    found = None
    for m in _HEADER.finditer(src.bare, 0, at):
        end = close_of(src.bare, m.end() - 1)
        if end > at:
            found = m
    if found is None:
        return None
    parts = re.split(r"\s*::\s*", found.group(1).strip())
    return "::".join(parts[-2:]) if len(parts) > 1 else None


# obj.method(...) and obj->method(...), and where obj is made: `Base& obj = Derived();`,
# `Base *obj = new Derived;`.
_METHOD_CALL = re.compile(r"(?<![\w.>:])([A-Za-z_]\w*)\s*(?:\.|->)\s*([A-Za-z_]\w*)\s*\(")


def _class_of(src: Source, obj: str, a: int, at: int) -> str | None:
    rx = rf"(?<![\w.>]){re.escape(obj)}\s*=\s*(?:new\s+)?(?:\w+\s*::\s*)*([A-Za-z_]\w*)\s*(?:\(|;)"
    made = list(re.finditer(rx, src.bare[a:at]))
    return made[-1].group(1) if made else None


def _learn_file(rel: str, text: str, prog: Program) -> None:
    from worker.jobs.code_patterns.own_c import sink_names

    src = Source(rel, "c", text)
    origins = Origins(src)
    scope = _Scope(src)
    for rule, name, at in sink_names(src, origins):
        held = carrier(origins, name, at)
        if held is None:
            continue
        fname, index = held
        sink = Sink(index, rule, rel, src.line(at))
        if index < 0:
            prog.variables.setdefault(fname, set()).add(sink)
        elif fname not in _KEYWORDS:
            prog.sinks.setdefault(scope.keys(fname, at)[0], set()).add(sink)
            if method := _method_at(src, at):  # Class::action, for obj.action(...) elsewhere
                prog.sinks.setdefault(method, set()).add(sink)
    reads = _READS.search(src.bare) is not None
    for m in _HEADER.finditer(src.bare):
        fname = re.split(r"\s*::\s*", m.group(1))[-1]
        if fname in _KEYWORDS:
            continue
        body = m.end() - 1
        end = close_of(src.bare, body)
        if end < 0:
            continue
        names = params(m.group(2))
        me = scope.keys(fname, m.start())[0]
        returns = reads and any(
            origins.outside(r.group(1), body + r.start())
            for r in re.finditer(r"\breturn\s+([A-Za-z_]\w*)\s*;", src.bare[body:end])
        )
        fills = frozenset(
            i for i, p in enumerate(names) if reads and p and origins.pasted(p, body, end)
        )
        if fname not in scope.statics:
            prog._seen.setdefault(fname, []).append((returns, fills))
        if not any(names):
            continue
        for c in _CALL.finditer(src.bare, body, end):
            callee = c.group(1)
            if callee in _KEYWORDS or callee == fname:
                continue
            for j, span in enumerate(args_at(src, c.end() - 1)):
                arg = plain_name(src, span)
                held = carrier(origins, arg, c.start()) if arg else None
                if held and held[1] >= 0 and held[0] == fname:
                    for key in scope.keys(callee, c.start()):
                        prog.edges.add((me, held[1], key, j))


def learn(texts: Iterator[tuple[str, str]], stop_at: float) -> Program:
    """The first pass over a program's C and C++ files (rel, text), then what each function's
    parameters reach through the functions it hands them to."""
    prog = Program()
    for rel, text in texts:
        if time.monotonic() > stop_at:
            break
        if not left_alone(rel):
            _learn_file(rel, text, prog)
    for name, seen in prog._seen.items():
        if all(r for r, _ in seen):
            prog.returns.add(name)
        if common := frozenset.intersection(*(f for _, f in seen)):
            prog.fills[name] = set(common)
    for _ in range(ROUNDS):
        grew = False
        for f, i, g, j in prog.edges:
            for s in list(prog.sinks.get(g, ())):
                into = prog.sinks.setdefault(f, set())
                new = Sink(i, s.rule, s.file, s.line)
                if s.index == j and new not in into and len(into) < MAX_SINKS:
                    into.add(new)
                    grew = True
        if not grew:
            break
    return prog


# --- the second pass: a call in this file -------------------------------------------------------


def _holds_outside(origins: Origins, name: str, at: int) -> bool:
    """Outside text in the variable, or put into one of its parts above in its function
    (`arr[2] = data;`, `s.field = data;`, `list.push_back(data);`)."""
    if origins.outside(name, at):
        return True
    src = origins.src
    fn = function_at(src, at)
    if fn is None:
        return False
    n = re.escape(name)
    rx = (
        rf"(?<![\w.>]){n}\s*(?:\[[^\]]*\]|(?:\.|->)\s*\w+)\s*=(?!=)\s*([A-Za-z_]\w*)\s*;"
        rf"|(?<![\w.>]){n}\s*\.\s*(?:push_back|push_front|insert|emplace_back)\s*\("
        r"(?:[^;()]*(?:\([^()]*\))?[^;()]*,)?\s*([A-Za-z_]\w*)\s*\)\s*;"
    )
    return any(
        origins.outside(m.group(1) or m.group(2), fn[2] + m.start())
        for m in re.finditer(rx, src.bare[fn[2] : at])
    )


def cross(src: Source, origins: Origins) -> Iterator[Found]:
    """Calls in this file that hand text from outside to a parameter another file's function
    reaches a shell command or a format with, and the program's variables set to such text."""
    prog: Program | None = getattr(src.repo, "c_program", None) if src.repo else None
    if prog is None or not (prog.sinks or prog.variables):
        return
    scope = _Scope(src)
    # A function pointer set to a function counts as it inside the function that set it.
    aliases: list[tuple[str, str, int, int]] = []
    for m in _POINTER.finditer(src.bare):
        holder = function_at(src, m.start())
        if holder:
            aliases.append((m.group(1), m.group(2), m.end(), holder[3]))
    for c in _CALL.finditer(src.bare):
        name = next(
            (g for p, g, a, b in aliases if p == c.group(1) and a <= c.start() < b), c.group(1)
        )
        key = next((k for k in scope.keys(name, c.start()) if k in prog.sinks), None)
        if key is None or not src.is_code(c.start()) or function_at(src, c.start()) is None:
            continue  # not followed, or its definition or a prototype outside any function
        args = args_at(src, c.end() - 1)
        yield from _reached(src, origins, prog.sinks[key], args, c.start())
    if any("::" in k for k in prog.sinks):
        for c in _METHOD_CALL.finditer(src.bare):
            fn = function_at(src, c.start()) if src.is_code(c.start()) else None
            cls = _class_of(src, c.group(1), fn[2], c.start()) if fn else None
            if cls and (sinks := prog.sinks.get(f"{cls}::{c.group(2)}")):
                args = args_at(src, c.end() - 1)
                yield from _reached(src, origins, sinks, args, c.start())
    for var, sinks in prog.variables.items():
        rx = rf"(?<![\w.>]){re.escape(var)}\s*=(?!=)\s*([A-Za-z_]\w*)\s*;"
        for m in re.finditer(rx, src.bare):
            if src.is_code(m.start()) and origins.outside(m.group(1), m.start()):
                for s in sorted(sinks, key=lambda s: (s.file, s.line)):
                    if s.file != src.rel:
                        yield Found(s.rule, s.line, src.line(m.start()), at=s.file,
                                    origin_file=src.rel)  # fmt: skip


def _reached(
    src: Source, origins: Origins, sinks: set[Sink], args: list[tuple[int, int]], at: int
) -> Iterator[Found]:
    done: dict[int, bool] = {}
    for s in sorted(sinks, key=lambda s: (s.file, s.line)):
        if s.file == src.rel or s.index >= len(args):
            continue  # a place in this file is the in-file rule's
        if s.index not in done:
            arg = plain_name(src, args[s.index])
            done[s.index] = bool(arg) and _holds_outside(origins, arg or "", at)
        if done[s.index]:
            yield Found(s.rule, s.line, src.line(at), at=s.file, origin_file=src.rel)
