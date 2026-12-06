"""Database functions read from the repo's SQL files, as text: nothing is run. The files are read
in file-name order and each function is followed through create, create or replace, alter, drop,
grant and revoke, so a later migration can fix an earlier one. Reports a SECURITY DEFINER function
with no fixed search_path (definer_no_path), one in the public schema that anyone may call and
that never looks at who is calling (definer_exposed), and a PL/pgSQL body that runs SQL text
holding one of its text parameters as it is (dynamic_sql, read by sqldynamic). A function is told
apart by schema, name and number of arguments; alter, drop, grant and revoke apply to every
function of that name, which errs towards saying nothing.
PostgreSQL: https://www.postgresql.org/docs/current/sql-createfunction.html (EXECUTE goes to
PUBLIC by default; "Writing SECURITY DEFINER Functions Safely"). Supabase:
https://supabase.com/docs/guides/database/postgres/row-level-security (security definer functions).
Uses: re, worker.jobs.code_rules.{sqlpolicy,sqldynamic,sqlwords,model}, core.findings.
Used by: worker.jobs.code_rules.
"""

import re
from dataclasses import dataclass, field

from core.findings import Severity
from worker.jobs.code_rules import sqldynamic
from worker.jobs.code_rules.model import Place
from worker.jobs.code_rules.sqlpolicy import statements
from worker.jobs.code_rules.sqlwords import (
    NAME,
    QNAME,
    Schemas,
    grant,
    group_end,
    mask,
    no_comments,
    split_name,
    top_split,
)

_CREATE = re.compile(rf"(?is)^create\s+(or\s+replace\s+)?(?:function|procedure)\s+({QNAME})\s*\(")
_ALTER = re.compile(
    rf"(?is)^alter\s+(?:function|procedure|routine)\s+(?:if\s+exists\s+)?({QNAME})\s*"
    r"(?:\([^)]*\))?\s*(.*)$"
)
_DROP = re.compile(r"(?is)^drop\s+(?:function|procedure|routine)\s+(?:if\s+exists\s+)?(.+)$")
# MySQL writes "SQL SECURITY DEFINER" on every routine; that is another database.
_DEFINER = re.compile(r"(?i)(\bsql\s+)?\bsecurity\s+definer\b")
_INVOKER = re.compile(r"(?i)\bsecurity\s+invoker\b")
_SET_PATH = re.compile(r'(?i)\bset\s+"?search_path\b')
_RESET_PATH = re.compile(r'(?i)\breset\s+("?search_path\b|all\b)')
_TRIGGER = re.compile(r'(?i)\breturns\s+"?(event_)?trigger\b')
_LANGUAGE = re.compile(r"""(?i)\blanguage\s+['"]?""")
_AS_TEXT = re.compile(r"(?i)\bas\s+'")
_RENAME = re.compile(rf"(?i)\brename\s+to\s+({NAME})")
_MOVE = re.compile(rf"(?i)\bset\s+schema\s+({NAME})")
# The body asks who is calling: it may well refuse the wrong caller, which text can't settle.
_CALLER = re.compile(
    r'(?i)\bauth"?\s*\.\s*"?(uid|jwt|role|email)"?\s*\('
    r"|\b(current_user|session_user|current_role)\b|request\.jwt"
)
OPEN_TO = {"public", "anon"}


@dataclass
class Func:
    schema: str  # "" when the file set its own search_path and the name had none
    name: str
    file: str
    line: int
    definer: bool = False
    path_set: bool = False
    trigger: bool = False
    closed: bool = False  # EXECUTE taken from public or anon, and not given back
    watches: bool = False  # the body asks who is calling
    runs: bool = False  # the body runs a dynamic command
    body: str = ""  # lower-cased, comments out; kept for definer functions only
    joins: list[tuple[int, str]] = field(default_factory=list)  # (line, parameter)

    @property
    def label(self) -> str:
        return self.name if self.schema in ("public", "") else f"{self.schema}.{self.name}"


def _body(stmt: str, masked: str, spans: list[tuple[int, int]], after: int) -> tuple[str, int]:
    """(the function body, where it starts in the statement)."""
    for a, b in spans:
        if a >= after:
            return stmt[a:b], a
    if m := _AS_TEXT.search(masked, after):
        end = masked.find("'", m.end())
        return stmt[m.end() : len(stmt) if end < 0 else end].replace("''", "'"), m.end()
    return stmt[after:], after


def _create(
    m: re.Match[str], stmt: str, masked: str, spans: list[tuple[int, int]], rel: str, line: int
) -> tuple[Func, int]:
    """(the function as this statement writes it, how many arguments it takes)."""
    args_end = group_end(masked, m.end() - 1)
    args = stmt[m.end() : args_end - 1]
    head = masked[args_end:]
    body, at = _body(stmt, masked, spans, args_end)
    clean = no_comments(body)
    f = Func("", "", rel, line)
    f.definer = any(not d.group(1) for d in _DEFINER.finditer(head))
    f.path_set = bool(_SET_PATH.search(head))
    f.trigger = bool(_TRIGGER.search(head))
    f.watches = bool(_CALLER.search(clean))
    f.body = clean.lower() if f.definer else ""
    lang = _LANGUAGE.search(head)
    name = re.match(r"\w+", stmt[args_end + lang.end() :]) if lang else None
    if name and name.group(0).lower() == "plpgsql":
        found, f.runs = sqldynamic.joined(body, sqldynamic.text_params(args))
        first = line + stmt.count("\n", 0, at)
        f.joins = [(first + ln, param) for ln, param in found]
    return f, len([1 for a, b in top_split(mask(args)[0], ",") if args[a:b].strip()])


def _matching(funcs: dict[tuple[str, str, int], Func], schema: str, name: str) -> list[Func]:
    return [
        f
        for f in funcs.values()
        if f.name == name and (not schema or not f.schema or f.schema == schema)
    ]


def _alter(funcs: dict[tuple[str, str, int], Func], hit: list[Func], act: str) -> None:
    for f in hit:
        if _RESET_PATH.search(act):
            f.path_set = False
        elif _SET_PATH.search(act):
            f.path_set = True
        if any(not d.group(1) for d in _DEFINER.finditer(act)):
            f.definer = True
        elif _INVOKER.search(act):
            f.definer = False
    new_name, new_schema = _RENAME.search(act), _MOVE.search(act)
    if new_name or new_schema:
        for key in [k for k, f in funcs.items() if f in hit]:
            f = funcs.pop(key)
            f.name = split_name(new_name.group(1))[1] if new_name else f.name
            f.schema = split_name(new_schema.group(1))[1] if new_schema else f.schema
            funcs[(f.schema, f.name, key[2])] = f


def read(files: list[tuple[str, str]]) -> list[Func]:
    """The functions the SQL files leave behind, in the order the files run."""
    funcs: dict[tuple[str, str, int], Func] = {}
    closed_by_default: dict[str, bool] = {}  # schema, or "*" for every schema
    for rel, text in sorted(files):
        schemas = Schemas()
        for line, stmt in statements(text, bodies=True):
            masked, spans = mask(stmt)
            schemas.note(stmt, masked)
            if m := _CREATE.match(masked):
                f, count = _create(m, stmt, masked, spans, rel, line)
                f.schema, f.name = schemas.of(m.group(2))
                key = (f.schema, f.name, count)
                old = funcs.get(key)
                # CREATE OR REPLACE keeps who may run it; everything else is as written now.
                f.closed = (
                    old.closed
                    if old
                    else closed_by_default.get(f.schema, closed_by_default.get("*", False))
                )
                funcs[key] = f
            elif m := _ALTER.match(masked):
                _alter(funcs, _matching(funcs, *schemas.of(m.group(1))), m.group(2))
            elif m := _DROP.match(masked):
                for a, b in top_split(m.group(1), ","):
                    raw = re.sub(r"(?i)\s+(cascade|restrict)\s*$", "", m.group(1)[a:b])
                    gone = _matching(funcs, *schemas.of(raw.split("(")[0]))
                    for key in [k for k, f in funcs.items() if f in gone]:
                        del funcs[key]
            elif (g := grant(masked)) and g.kind == "function":
                if not (g.privs & {"execute", "all"} and g.roles & OPEN_TO):
                    continue
                if g.defaults:
                    closed_by_default.update(dict.fromkeys(g.every_in, not g.grant))
                    continue
                hit = [
                    f
                    for f in funcs.values()
                    if g.every_in and (f.schema in g.every_in or not f.schema)
                ]
                for raw in g.names:
                    hit += _matching(funcs, *schemas.of(raw))
                for f in hit:
                    f.closed = not g.grant
    return list(funcs.values())


def seen(funcs: list[Func]) -> dict[str, bool]:
    """Which kinds had anything to look at, so a pass is only said for what was read."""
    return {
        "definer_no_path": any(f.definer for f in funcs),
        "definer_exposed": any(f.definer and f.schema == "public" and not f.trigger for f in funcs),
        "dynamic_sql": any(f.runs for f in funcs),
    }


def places(funcs: list[Func]) -> list[Place]:
    checkers = {f.name for f in funcs if f.watches}
    out: list[Place] = []
    for f in sorted(funcs, key=lambda f: (f.file, f.line)):
        if f.definer and not f.path_set:
            what = f"function {f.label}"
            out.append(Place("definer_no_path", f.file, f.line, what, Severity.info))
        asks = f.watches or any(
            re.search(rf"(?<![\w$]){re.escape(n)}\s*\(", f.body) for n in checkers - {f.name}
        )
        if f.definer and f.schema == "public" and not (f.trigger or f.closed or asks):
            out.append(Place("definer_exposed", f.file, f.line, f"function {f.label}"))
        for line, param in f.joins:
            what = f'function {f.label}: puts "{param}" into SQL it runs'
            level = Severity.medium if f.definer else Severity.info
            out.append(Place("dynamic_sql", f.file, line, what, level))
    return out
