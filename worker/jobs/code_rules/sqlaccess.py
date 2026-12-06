"""Four more things read from the repo's SQL files, as text, in file-name order so a later
migration can undo an earlier one. A view in the public schema over a table with row-level
security that is not created or altered to security_invoker (view_no_invoker); a policy whose
condition reads user_metadata, which the signed-in user can edit (policy_user_metadata); a grant
that lets anon or PUBLIC change or delete rows of a table that ends with row-level security off
(broad_grant); and a role given BYPASSRLS (role_bypassrls). Left alone: a view that filters by the
caller itself, one over a table everyone may read anyway, a view or table taken back from anon, a
table the files never create, an insert-only grant, a schema anon was never let into, and
Supabase's own roles.
PostgreSQL: sql-createview.html (security_invoker), sql-grant.html, sql-createrole.html (BYPASSRLS),
under https://www.postgresql.org/docs/current/. Supabase:
https://supabase.com/docs/guides/database/postgres/row-level-security (views, user_metadata,
grants).
Uses: re, worker.jobs.code_rules.{sqlpolicy,sqlwords,model}, core.findings.
Used by: worker.jobs.code_rules.
"""

import re
from dataclasses import dataclass, field

from core.findings import Severity
from worker.jobs.code_rules import sqlpolicy
from worker.jobs.code_rules.model import Place
from worker.jobs.code_rules.sqlwords import NAME, QNAME, Grant, Schemas, grant, group_end, mask

_VIEW = re.compile(
    rf"(?is)^create\s+(?:or\s+replace\s+)?(temp\s+|temporary\s+)?(?:recursive\s+)?view\s+({QNAME})"
)
_ALTER_VIEW = re.compile(rf"(?is)^alter\s+view\s+(?:if\s+exists\s+)?({QNAME})\s+(.*)$")
_DROP = re.compile(r"(?is)^drop\s+(view|table|role|user)\s+(?:if\s+exists\s+)?(.+)$")
_INVOKER = re.compile(r"""(?i)\bsecurity_invoker\b"?\s*(?:=\s*'?\s*(\w+))?""")
_FROM = re.compile(rf"(?i)\b(?:from|join)\s+(?:only\s+)?({QNAME})")
# Dumps quote every name: "auth"."uid"().
_CALLER = re.compile(r'(?i)\bauth"?\s*\.\s*"?(uid|jwt|role|email)"?\s*\(|\bcurrent_user\b')
_TABLE = re.compile(rf"(?is)^create\s+(?:unlogged\s+)?table\s+(?:if\s+not\s+exists\s+)?({QNAME})")
_ALTER_TABLE = re.compile(
    rf"(?is)^alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?({QNAME})\s+(.*)$"
)
_RLS = re.compile(r"(?i)\b(enable|disable)\s+row\s+level\s+security\b")
_ALTER_POLICY = re.compile(rf"(?is)^alter\s+policy\s+({NAME})\s+on\s+({QNAME})(.*)$")
_ROLE = re.compile(rf"(?is)^(?:create|alter)\s+(?:role|user)\s+({NAME})\s+(.*)$")
_JWT = re.compile(r'(?i)\bauth"?\s*\.\s*"?jwt"?\s*\(')
_USER_KEY = re.compile(r"'user_metadata'|'\{\s*user_metadata\b")
_RAW_USER = re.compile(r"(?i)\braw_user_meta_data\b")
_OURS = re.compile(r"^(service_role|postgres|supabase_\w+)$")  # Supabase's own roles
_CHANGES = {"update", "delete", "truncate", "all"}
_WHO = {"anon": "anyone may", "public": "every database role, visitors included, may"}
VISITORS = ("anon", "public")


@dataclass
class View:
    name: str
    file: str
    line: int
    invoker: bool
    reads: list[str]  # public tables its query names
    own_filter: bool  # the query asks who is calling
    closed: bool = False  # taken back from anon


@dataclass
class Granted:
    schema: str
    name: str
    rls: bool = False
    by: dict[str, tuple[str, int]] = field(default_factory=dict)  # role -> where it was granted


@dataclass
class Access:
    views: dict[str, View] = field(default_factory=dict)
    metadata: dict[tuple[str, str], Place] = field(default_factory=dict)  # (table, policy)
    policies: int = 0
    tables: dict[tuple[str, str], Granted] = field(default_factory=dict)
    usage: dict[str, set[str]] = field(default_factory=dict)  # schema -> roles let in
    later: dict[tuple[str, str], tuple[str, int]] = field(default_factory=dict)  # default grants
    grants: int = 0
    roles: dict[str, tuple[str, int]] = field(default_factory=dict)
    role_statements: int = 0


def _on(value: str | None) -> bool:
    return value is None or value.lower() in ("true", "on", "1", "yes", "t")


def _view(m: re.Match[str], stmt: str, masked: str, name: str, rel: str, line: int) -> View:
    at = m.end()
    lead = re.match(r"\s*\(", masked[at:])
    if lead:  # the column list
        at = group_end(masked, at + lead.end() - 1)
    options = re.match(r"(?is)\s*with\s*\(", masked[at:])
    invoker = False
    if options:
        end = group_end(masked, at + options.end() - 1)
        found = _INVOKER.search(stmt[at:end])
        invoker = bool(found) and _on(found.group(1) if found else None)
        at = end
    query = masked[at:]
    reads = [n for n in (sqlpolicy._public(r) for r in _FROM.findall(query)) if n]
    return View(name, rel, line, invoker, reads, bool(_CALLER.search(query)))


def _metadata(expr: str) -> bool:
    masked = mask(expr)[0]
    jwt = _JWT.search(masked) or "request.jwt" in expr
    return bool(_RAW_USER.search(masked) or (jwt and _USER_KEY.search(expr)))


def _table(raw: str) -> str:
    """schema.name, with public written out, so `notes` and `public.notes` are one table."""
    schema, name = sqlpolicy._ident(raw)
    return f"{schema or 'public'}.{name}"


def _policy(acc: Access, stmt: str, rel: str, line: int) -> bool:
    """Follow one CREATE, ALTER or DROP POLICY; False when the statement is none of them."""
    if m := sqlpolicy._POLICY.match(stmt):
        raw, p = sqlpolicy._policy(m, rel, line)
        key, using, check, replaced = (_table(raw), p.name), p.using, p.check, True
        acc.policies += 1
    elif m := _ALTER_POLICY.match(stmt):
        key = (_table(m.group(2)), m.group(1).strip('"'))
        using = sqlpolicy._expr(m.group(3), "using")
        check = sqlpolicy._expr(m.group(3), r"with\s+check")
        replaced = bool(using or check)
    elif m := sqlpolicy._DROP_POLICY.match(stmt):
        key, using, check, replaced = (_table(m.group(2)), m.group(1).strip('"')), "", "", True
    else:
        return False
    if _metadata(using) or _metadata(check):
        what = f'policy "{key[1]}" on {key[0].removeprefix("public.")}'
        acc.metadata[key] = Place("policy_user_metadata", rel, line, what)
    elif replaced:
        acc.metadata.pop(key, None)
    return True


def _grant(acc: Access, g: Grant, schemas: Schemas, rel: str, line: int) -> None:
    who = [r for r in VISITORS if r in g.roles]
    if g.kind == "schema" and g.grant and g.privs & {"usage", "all"}:
        for raw in g.names:
            acc.usage.setdefault(schemas.of(raw)[1], set()).update(g.roles)
    if g.kind != "table" or not who:
        return
    acc.grants += 1
    named = {sqlpolicy._public(raw) for raw in g.names}
    for name, view in acc.views.items():  # ALL TABLES IN SCHEMA covers views too
        if "anon" in who and not g.defaults and ("public" in g.every_in or name in named):
            view.closed = not g.grant
    changes = bool(g.privs & _CHANGES)
    if g.defaults:
        for schema in g.every_in:
            for role in who:
                if g.grant and changes:
                    acc.later[(schema, role)] = (rel, line)
                elif not g.grant:
                    acc.later.pop((schema, role), None)
        return
    hit = [t for t in acc.tables.values() if t.schema in g.every_in]
    hit += [t for t in (acc.tables.get(schemas.of(raw)) for raw in g.names) if t]
    for t in hit:
        for role in who:
            if g.grant and changes:
                t.by[role] = (rel, line)
            elif not g.grant:
                t.by.pop(role, None)


def read(files: list[tuple[str, str]]) -> Access:
    acc = Access()
    for rel, text in sorted(files):
        schemas = Schemas()
        for line, stmt in sqlpolicy.statements(text):
            masked = mask(stmt)[0]
            schemas.note(stmt, masked)
            if m := _VIEW.match(masked):
                schema, name = schemas.of(m.group(2))
                if schema == "public" and not m.group(1):
                    old = acc.views.get(name)
                    acc.views[name] = _view(m, stmt, masked, name, rel, line)
                    acc.views[name].closed = bool(old and old.closed)  # replacing keeps grants
            elif m := _ALTER_VIEW.match(masked):
                view = acc.views.get(sqlpolicy._public(m.group(1)) or "")
                option = _INVOKER.search(stmt[m.start(2) :])
                if view and option:
                    reset = re.match(r"(?i)\s*reset\b", m.group(2))
                    view.invoker = not reset and _on(option.group(1))
            elif m := _DROP.match(masked):
                for raw in m.group(2).split(","):
                    raw = re.sub(r"(?i)\s+(cascade|restrict)\s*$", "", raw).strip()
                    kind = m.group(1).lower()
                    if kind == "view":
                        acc.views.pop(sqlpolicy._public(raw) or "", None)
                    elif kind == "table":
                        acc.tables.pop(schemas.of(raw), None)
                        for key in [k for k in acc.metadata if k[0] == _table(raw)]:
                            del acc.metadata[key]
                    else:
                        acc.roles.pop(raw.strip('"').lower(), None)
            elif m := _TABLE.match(masked):
                schema, name = schemas.of(m.group(1))
                if schema and (schema, name) not in acc.tables:
                    t = acc.tables[(schema, name)] = Granted(schema, name)
                    for role in VISITORS:
                        where = acc.later.get((schema, role)) or acc.later.get(("*", role))
                        if where:
                            t.by[role] = where
            elif m := _ALTER_TABLE.match(masked):
                table = acc.tables.get(schemas.of(m.group(1)))
                state = _RLS.search(m.group(2))
                if table and state:
                    table.rls = state.group(1).lower() == "enable"
            elif m := _ROLE.match(masked):
                acc.role_statements += 1
                name = m.group(1).strip('"').lower()
                if re.search(r"(?i)\bnobypassrls\b", m.group(2)):
                    acc.roles.pop(name, None)
                elif re.search(r"(?i)\bbypassrls\b", m.group(2)):
                    acc.roles[name] = (rel, line)
            elif _policy(acc, stmt, rel, line):
                pass
            elif g := grant(masked):
                _grant(acc, g, schemas, rel, line)
    return acc


def seen(acc: Access, tables: dict[str, sqlpolicy.Table]) -> dict[str, bool]:
    """Which kinds had anything to look at, so a pass is only said for what was read."""
    protected = {t.name for t in tables.values() if t.rls}
    return {
        "view_no_invoker": any(protected & set(v.reads) for v in acc.views.values()),
        "policy_user_metadata": acc.policies > 0,
        "broad_grant": acc.grants > 0,
        "role_bypassrls": acc.role_statements > 0,
    }


def _hidden(t: sqlpolicy.Table) -> bool:
    """Row-level security is on and no policy lets every visitor read the table anyway."""
    everyone = any(
        p.command in ("select", "all") and sqlpolicy._opens_for(p) == "anyone" for p in t.policies
    )
    return t.rls and not everyone


def places(acc: Access, tables: dict[str, sqlpolicy.Table]) -> list[Place]:
    out: list[Place] = []
    for v in acc.views.values():
        over = [n for n in dict.fromkeys(v.reads) if n in tables and _hidden(tables[n])]
        if over and not (v.invoker or v.closed or v.own_filter):
            what = f"view {v.name}: shows rows of {', '.join(over)}"
            out.append(Place("view_no_invoker", v.file, v.line, what))
    out += acc.metadata.values()
    for t in acc.tables.values():
        known = tables.get(t.name) if t.schema == "public" else None
        if t.rls or (t.schema == "public" and not (known and known.revoked)):
            continue  # protected, or already reported as a table without row-level security
        for role, (file, line) in t.by.items():
            let_in = t.schema == "public" or acc.usage.get(t.schema, set()) & set(VISITORS)
            if let_in:
                name = t.name if t.schema == "public" else f"{t.schema}.{t.name}"
                what = f"table {name}: {_WHO[role]} change or delete its rows"
                out.append(Place("broad_grant", file, line, what))
                break
    for name, (file, line) in acc.roles.items():
        if _OURS.match(name):
            continue
        # anon and authenticated are the roles every request from the browser runs as.
        level = Severity.critical if name in ("anon", "authenticated") else Severity.info
        out.append(Place("role_bypassrls", file, line, f"role {name}", level))
    return sorted(out, key=lambda p: (p.file, p.line, p.kind))
