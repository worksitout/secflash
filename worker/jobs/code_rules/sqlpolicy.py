"""Supabase row-level security read from the repo's SQL files, as text: nothing is run. The files
(supabase/migrations/*.sql, schema.sql and other SQL that talks to Supabase's roles) are read in
file-name order, which is migration order, and the state of each public table is followed through
create, alter, policy, drop and revoke statements. It then reports a table that never turns
row-level security on (rls_off), one with it on and no policy (rls_no_policy), and a policy that
lets everyone in on a table holding one user's rows (rls_open). Misses what it can't parse (a
statement built in a function, a table made by a tool the files don't show); a table whose access
is revoked from anon and authenticated is left alone.
Uses: re, worker.jobs.code_rules.model, core.findings. Used by: worker.jobs.code_rules.
"""

import re
from dataclasses import dataclass, field

from core.findings import Severity
from worker.jobs.code_rules.model import Place

OWNER_COLUMNS = {"user_id", "owner_id", "profile_id", "created_by"}
# SELECT-true is public by design on many tables (posts, products). Only a table whose name says
# it holds private rows is reported for reading; writes open to everyone are reported on any table
# with an owner column.
PRIVATE_NAME = re.compile(
    r"(?i)message|order|invoice|payment|subscription|customer|account|address|document|file|note"
    r"|chat|conversation|token|secret|setting|session|member|booking|ticket|transaction|wallet"
    r"|history|email|credential|api_?key|notification|billing"
)
SUPABASE_SQL = re.compile(
    r"(?i)auth\.uid\(\)|auth\.users|auth\.role\(\)|\banon\b|\bauthenticated\b|supabase"
)
DOES = {
    "select": "read every row",
    "insert": "add rows",
    "update": "change every row",
    "delete": "delete every row",
    "all": "read and change every row",
}
_OPEN = {
    "true",
    "1=1",
    "auth.role='authenticated'",
    "auth.uidisnotnull",
    "selectauth.uidisnotnull",
    "selectauth.role='authenticated'",
}
_DOLLAR = re.compile(r"\$([A-Za-z_]\w*)?\$")
_NOT_COLUMN = {"constraint", "primary", "foreign", "unique", "check", "like", "exclude", "period"}


_DO_BLOCK = re.compile(r"(?is)\s*do(\s+language\s+\w+)?\s*")
_DYNAMIC = re.compile(r"(?i)\bexecute\b")  # a statement built as text: can't be read
_SQL_START = re.compile(
    r"(?i)\b(create\s+(or\s+replace\s+)?policy|create\s+(unlogged\s+)?table|alter\s+table"
    r"|drop\s+policy|drop\s+table|revoke|grant)\b"
)


def _from_keyword(stmt: str) -> tuple[str, int]:
    """(the statement, lines cut off its front): inside a DO block it starts after the plpgsql
    wrapping (BEGIN, IF ... THEN)."""
    m = _SQL_START.search(stmt)
    return (stmt[m.start() :], stmt.count("\n", 0, m.start())) if m else (stmt, 0)


@dataclass
class Policy:
    name: str
    command: str  # all, select, insert, update, delete
    roles: set[str]  # empty = every role (public)
    using: str
    check: str
    restrictive: bool
    file: str
    line: int


@dataclass
class Table:
    name: str
    file: str
    line: int
    columns: set[str] = field(default_factory=set)
    rls: bool = False
    revoked: bool = False
    policies: list[Policy] = field(default_factory=list)

    @property
    def owned(self) -> bool:
        return bool(self.columns & OWNER_COLUMNS)


def statements(text: str, bodies: bool = False) -> list[tuple[int, str]]:
    """(first line, text) of each statement, with comments removed and dollar-quoted bodies
    (function bodies) emptied, so a `;` inside one never splits a statement. With `bodies` the
    dollar-quoted text is kept as written (comments included) for the function rules."""
    out: list[tuple[int, str]] = []
    buf: list[str] = []
    line, start = 1, 0
    i, n = 0, len(text)

    def flush() -> None:
        body = "".join(buf).strip()
        if body:
            out.append((start, body))
        buf.clear()

    while i < n:
        c = text[i]
        if c == "\n":
            line += 1
        if c == "-" and text.startswith("--", i):
            i = text.find("\n", i)
            i = n if i < 0 else i
            continue
        if c == "/" and text.startswith("/*", i):
            end = text.find("*/", i + 2)
            end = n if end < 0 else end + 2
            line += text.count("\n", i, end)
            i = end
            continue
        if c in "'\"":
            end = i + 1
            while end < n and not (text[end] == c and text[end : end + 2] != c * 2):
                end += 2 if text[end] == c else 1
            end = min(end + 1, n)
            line += text.count("\n", i, end)
            if not buf:
                start = line - text.count("\n", i, end)
            buf.append(text[i:end])
            i = end
            continue
        if c == "$" and (m := _DOLLAR.match(text, i)):
            close = text.find(m.group(0), m.end())
            end = n if close < 0 else close + len(m.group(0))
            if close >= 0 and _DO_BLOCK.fullmatch("".join(buf)):
                # A DO block runs its statements now, so what it creates counts. A function body
                # stays emptied: it only runs when something calls it.
                for ln, stmt in statements(text[m.end() : close], bodies):
                    if not _DYNAMIC.search(stmt):
                        cut, skipped = _from_keyword(stmt)
                        out.append((line + ln - 1 + skipped, cut))
            line += text.count("\n", i, end)
            buf.append(text[i:end] if bodies else "$$ $$")
            i = end
            continue
        if c == ";":
            flush()
        elif buf or not c.isspace():
            if not buf:
                start = line
            buf.append(c)
        i += 1
    flush()
    return out


def _ident(raw: str) -> tuple[str | None, str]:
    """(schema, name) of a possibly quoted, possibly schema-qualified name, lower-cased."""
    parts = re.findall(r'"([^"]+)"|([^.\s"]+)', raw.strip().rstrip(","))
    names = [(a or b).lower() for a, b in parts]
    return (names[-2] if len(names) > 1 else None), (names[-1] if names else "")


def _public(raw: str) -> str | None:
    """The table name when the table is in the public schema, else None."""
    schema, name = _ident(raw)
    return name if schema in (None, "public") and name else None


def _group(text: str, open_at: int) -> tuple[str, int]:
    """The text inside the bracket that opens at open_at, and the index after its closing one."""
    depth = 0
    for i in range(open_at, len(text)):
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            depth -= 1
            if depth == 0:
                return text[open_at + 1 : i], i + 1
    return text[open_at + 1 :], len(text)


def _columns(body: str) -> set[str]:
    cols: set[str] = set()
    depth = 0
    item: list[str] = []
    for ch in [*body, ","]:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            name = re.match(r'\s*("[^"]+"|\w+)', "".join(item))
            if name and name.group(1).lower() not in _NOT_COLUMN:
                cols.add(name.group(1).strip('"').lower())
            item = []
        else:
            item.append(ch)
    return cols


_CREATE = re.compile(r"create\s+table\s+(?:if\s+not\s+exists\s+)?([^\s(]+)\s*\(", re.I)
_ALTER = re.compile(r"alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?([^\s]+)\s+(.*)", re.I | re.S)
_ADD = re.compile(r'(?:^|,)\s*add\s+(?:column\s+)?(?:if\s+not\s+exists\s+)?("[^"]+"|\w+)', re.I)
_POLICY = re.compile(r'create\s+policy\s+("[^"]*"|\S+)\s+on\s+([^\s]+)(.*)', re.I | re.S)
_DROP_POLICY = re.compile(
    r'drop\s+policy\s+(?:if\s+exists\s+)?("[^"]*"|\S+)\s+on\s+([^\s;]+)', re.I
)
_DROP_TABLE = re.compile(r"drop\s+table\s+(?:if\s+exists\s+)?(.+)", re.I | re.S)
_REVOKE = re.compile(r"revoke\s+.*?\bon\s+(?P<on>.+?)\s+from\s+(?P<roles>.+)", re.I | re.S)


def _expr(rest: str, keyword: str) -> str:
    m = re.search(rf"\b{keyword}\s*\(", rest, re.I)
    if not m:
        return ""
    return _group(rest, m.end() - 1)[0]


def _policy(m: re.Match[str], file: str, line: int) -> tuple[str, Policy]:
    rest = m.group(3)
    command = re.search(r"\bfor\s+(all|select|insert|update|delete)\b", rest, re.I)
    roles = re.search(r"\bto\s+(.+?)(?=\s+(?:using|with\s+check)\b|$)", rest, re.I | re.S)
    names = {r.strip().strip('"').lower() for r in roles.group(1).split(",")} if roles else set()
    policy = Policy(
        name=m.group(1).strip('"'),
        command=command.group(1).lower() if command else "all",
        roles=names,
        using=_expr(rest, "using"),
        check=_expr(rest, r"with\s+check"),
        restrictive=bool(re.search(r"\bas\s+restrictive\b", rest, re.I)),
        file=file,
        line=line,
    )
    return m.group(2), policy


def read(files: list[tuple[str, str]]) -> dict[str, Table]:
    """The public tables the SQL files leave behind, in the order the files run."""
    tables: dict[str, Table] = {}
    schema_closed = False
    for rel, text in sorted(files):
        for line, stmt in statements(text):
            if m := _CREATE.match(stmt):
                name = _public(m.group(1))
                if name:
                    t = tables.setdefault(name, Table(name, rel, line))
                    t.columns |= _columns(_group(stmt, m.end() - 1)[0])
            elif m := _ALTER.match(stmt):
                name = _public(m.group(1))
                found = tables.get(name or "")
                if found is None:
                    continue
                t = found
                act = m.group(2)
                if re.search(r"\benable\s+row\s+level\s+security\b", act, re.I):
                    t.rls = True
                elif re.search(r"\bdisable\s+row\s+level\s+security\b", act, re.I):
                    t.rls = False
                for col in _ADD.findall(act):
                    if col.lower() not in _NOT_COLUMN:
                        t.columns.add(col.strip('"').lower())
            elif m := _POLICY.match(stmt):
                raw, policy = _policy(m, rel, line)
                name = _public(raw)
                if name in tables:
                    tables[name].policies.append(policy)
            elif m := _DROP_POLICY.match(stmt):
                name = _public(m.group(2))
                if name in tables:
                    gone = m.group(1).strip('"')
                    tables[name].policies = [p for p in tables[name].policies if p.name != gone]
            elif m := _DROP_TABLE.match(stmt):
                for raw in m.group(1).split(","):
                    tables.pop(_public(raw.split()[0] if raw.split() else "") or "", None)
            elif m := _REVOKE.match(stmt):
                roles = {r.strip().strip('"').lower() for r in m.group("roles").split(",")}
                if {"anon", "authenticated"} <= roles:
                    target = m.group("on")
                    if re.search(r"all\s+tables\s+in\s+schema\s+public", target, re.I):
                        schema_closed = True
                    else:
                        tail = re.sub(r"(?i)^table\s+", "", target.strip())
                        for raw in tail.split(","):
                            name = _public(raw)
                            if name in tables:
                                tables[name].revoked = True
    if schema_closed:
        for t in tables.values():
            t.revoked = True
    return tables


def _open(expr: str) -> bool:
    return re.sub(r"[\s()]+", "", expr.lower()) in _OPEN


def _opens_for(p: Policy) -> str:
    """ "anyone" or "any signed-in user" when the policy lets that group through for a command it
    covers, else "". A restrictive policy only narrows, and other roles aren't a public door."""
    if p.restrictive or (p.roles and not p.roles & {"anon", "authenticated", "public"}):
        return ""
    using, check = _open(p.using), _open(p.check)
    opened = check if p.command == "insert" else using or (p.command == "all" and check)
    if not opened:
        return ""
    guest = not p.roles or p.roles & {"anon", "public"}
    return "anyone" if guest else "any signed-in user"


def places(tables: dict[str, Table]) -> list[Place]:
    out: list[Place] = []
    for t in sorted(tables.values(), key=lambda t: (t.file, t.line)):
        if t.name.startswith(("_", "pg_")) or t.name == "schema_migrations":
            continue
        owner = " (it has a " + sorted(t.columns & OWNER_COLUMNS)[0] + " column)" if t.owned else ""
        if not t.rls and not t.revoked:
            out.append(Place("rls_off", t.file, t.line, f"table {t.name}{owner}"))
        if t.rls and not t.policies:
            out.append(Place("rls_no_policy", t.file, t.line, f"table {t.name}", Severity.info))
        if not t.owned:
            continue
        for p in t.policies:
            who = _opens_for(p)
            if not who:
                continue
            if p.command == "select" and not PRIVATE_NAME.search(t.name):
                continue
            what = f'policy "{p.name}" on {t.name}: lets {who} {DOES[p.command]}'
            out.append(Place("rls_open", p.file, p.line, what))
    return out
