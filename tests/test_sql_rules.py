"""Tests for the SQL rules beyond tables and policies (SF-SEC-750 to 756; worker.jobs.code_rules
sqlfunctions, sqldynamic, sqlaccess): each rule on the shapes it must report and, at more length,
on the ones it must leave alone (fixed later in the same or a later file, safe forms, comments
and string literals that only contain the words, quoted and schema-qualified names, statements
split over lines). No database: the SQL is only read as text.

Uses: worker.jobs.code_rules.{sqlpolicy,sqlfunctions,sqldynamic,sqlaccess}. Used by: pytest.
"""

import pytest

from worker.jobs.code_rules import sqlaccess, sqldynamic, sqlfunctions, sqlpolicy
from worker.jobs.code_rules.model import Place

BODY = "as $$ begin perform 1; end $$"
NOTES = """
create table public.notes (id int primary key, user_id uuid, body text);
alter table public.notes enable row level security;
create policy "own" on public.notes for select using (auth.uid() = user_id);
"""


def _places(*files: str) -> list[Place]:
    named = [(f"{i:03d}.sql", sql) for i, sql in enumerate(files)]
    tables = sqlpolicy.read(named)
    funcs = sqlfunctions.read(named)
    return sqlfunctions.places(funcs) + sqlaccess.places(sqlaccess.read(named), tables)


def _kinds(*files: str) -> list[str]:
    return [p.kind for p in _places(*files)]


def _only(kind: str, *files: str) -> list[str]:
    return [p.what for p in _places(*files) if p.kind == kind]


# --- a privileged function with no fixed search path (SF-SEC-750) ----------------------------


@pytest.mark.parametrize(
    "sql",
    [
        f"create function private.f() returns void language plpgsql security definer {BODY};",
        f"CREATE OR REPLACE FUNCTION private.f()\nRETURNS void\nLANGUAGE plpgsql\nSECURITY\n"
        f"  DEFINER\n{BODY};",
        f"create function private.f() returns void external security definer {BODY} "
        "language plpgsql;",
        f'create function "private"."f"(a int) returns void security definer {BODY};',
        f"create procedure private.f() language plpgsql security definer {BODY};",
    ],
)
def test_definer_function_without_a_search_path(sql: str) -> None:
    assert _only("definer_no_path", sql) == ["function private.f"]


@pytest.mark.parametrize(
    "clause",
    [
        "security definer set search_path = ''",
        "security definer set search_path = public, pg_temp",
        "security definer\n  SET search_path TO pg_catalog",
        "set search_path from current security definer",
        "security invoker",
        "",
    ],
)
def test_a_fixed_search_path_or_caller_rights_is_left_alone(clause: str) -> None:
    sql = f"create function private.f() returns void language plpgsql {clause} {BODY};"
    assert _kinds(sql) == []


def test_a_later_statement_or_migration_fixes_the_search_path() -> None:
    bare = f"create function private.f(a int) returns void security definer {BODY};"
    assert _kinds(bare + "\nalter function private.f(int) set search_path = '';") == []
    assert _kinds(bare, 'ALTER FUNCTION "private"."f"(a int)\n  SET search_path = public;') == []
    assert _kinds(bare, "alter function private.f security invoker;") == []
    assert _kinds(bare, "drop function if exists private.f(int) cascade;") == []
    fixed = bare.replace("create", "create or replace").replace(
        "definer", "definer set search_path=''"
    )
    assert _kinds(bare, fixed) == []
    # ... and a later one can break it again: the last word counts.
    assert _kinds(fixed, bare.replace("create", "create or replace")) == ["definer_no_path"]
    assert _kinds(fixed, "alter function private.f reset search_path;") == ["definer_no_path"]
    assert _kinds(fixed, "alter function private.f rename to g;") == []


def test_overloads_are_told_apart_by_argument_count() -> None:
    sql = (
        f"create function private.f(a int) returns void security definer set search_path='' {BODY};"
        f"create function private.f(a int, b int) returns void security definer {BODY};"
    )
    assert _only("definer_no_path", sql) == ["function private.f"]


@pytest.mark.parametrize(
    "sql",
    [
        f"-- security definer\ncreate function private.f() returns void {BODY};",
        f"/* create function private.g() returns void security definer {BODY}; */",
        "create function private.f() returns text language sql as 'select ''security definer''';",
        "create function private.f() returns void language plpgsql as $$ begin\n"
        "  raise notice 'security definer'; -- security definer\nend $$;",
        "comment on function private.f() is 'runs as security definer';",
        "create definer=`root`@`localhost` procedure p() sql security definer begin select 1; end;",
    ],
)
def test_the_words_in_a_comment_a_string_or_another_database(sql: str) -> None:
    assert _kinds(sql) == []


# --- a privileged function visitors can run (SF-SEC-751) --------------------------------------

OPEN = f"create function public.wipe(target uuid) returns void security definer set search_path='' {BODY};"


def test_public_definer_function_is_open_by_default() -> None:
    assert _only("definer_exposed", OPEN) == ["function wipe"]
    assert _kinds(OPEN.replace("public.wipe", "wipe")) == ["definer_exposed"]  # no schema: public
    assert _kinds(OPEN.replace("public.wipe", '"public"."wipe"')) == ["definer_exposed"]
    # Taking it from signed-in users only still leaves visitors in.
    assert _kinds(OPEN, "revoke execute on function public.wipe from authenticated;") == [
        "definer_exposed"
    ]
    again = (
        "revoke all on function public.wipe from public;\ngrant execute on function wipe to anon;"
    )
    assert _kinds(OPEN, again) == ["definer_exposed"]


@pytest.mark.parametrize(
    "later",
    [
        "revoke execute on function public.wipe from public;",
        "revoke execute on function public.wipe(uuid) from anon;",
        "REVOKE ALL ON FUNCTION wipe(target uuid)\n  FROM PUBLIC, anon, authenticated;",
        'revoke all privileges on function "public"."wipe" from "anon";',
        "revoke execute on function public.other(int), public.wipe(uuid) from public;",
        "revoke execute on all functions in schema public from anon, authenticated;",
        "revoke all on all routines in schema public from public;",
        "alter function public.wipe(uuid) security invoker;",
        "alter function public.wipe set schema private;",
        "drop function public.wipe;",
    ],
)
def test_a_revoke_in_the_same_or_a_later_file_closes_it(later: str) -> None:
    assert _kinds(OPEN + "\n" + later) == []
    assert _kinds(OPEN, later) == []


def test_default_privileges_and_replacing_keep_it_closed() -> None:
    before = "alter default privileges revoke execute on functions from public;"
    assert _kinds(before, OPEN) == []
    scoped = "alter default privileges for role postgres in schema public\n"
    scoped += "  revoke execute on functions from anon, authenticated;"
    assert _kinds(scoped, OPEN) == []
    assert _kinds(OPEN, before) == ["definer_exposed"]  # only covers functions made afterwards
    revoke = "revoke execute on function public.wipe from public, anon;"
    assert _kinds(OPEN, revoke, OPEN.replace("create", "create or replace")) == []


@pytest.mark.parametrize(
    "sql",
    [
        OPEN.replace("public.wipe", "private.wipe"),
        OPEN.replace("public.wipe", "app_private.wipe"),
        OPEN.replace("returns void", "returns trigger"),
        OPEN.replace("returns void", "RETURNS event_trigger"),
        OPEN.replace("security definer", "security invoker"),
        "set search_path = private;\n" + OPEN.replace("public.wipe", "wipe"),
        "select pg_catalog.set_config('search_path', '', false);\n"
        + OPEN.replace("public.wipe", "wipe"),
        OPEN.replace("perform 1;", "if auth.uid() is null then raise exception 'no'; end if;"),
        OPEN.replace("perform 1;", "if current_user = 'anon' then return; end if;"),
    ],
)
def test_not_exposed_trigger_or_caller_checked_functions_are_left_alone(sql: str) -> None:
    assert _kinds(sql) == []


def test_a_function_that_calls_one_that_checks_the_caller_is_left_alone() -> None:
    checker = (
        "create function private.is_admin() returns boolean language sql as "
        "$$ select exists (select 1 from private.admins where id = auth.uid()) $$;"
    )
    guarded = OPEN.replace(
        "perform 1;", "if not private.is_admin() then raise exception 'no'; end if;"
    )
    assert _kinds(checker, guarded) == []
    # A comment that names the check is not a check.
    assert _kinds(checker, OPEN.replace("perform 1;", "perform 1; -- is_admin() auth.uid()")) == [
        "definer_exposed"
    ]


# --- SQL built from a parameter inside a function (SF-SEC-756) --------------------------------


def _fn(args: str, body: str, head: str = "language plpgsql") -> str:
    return f"create function private.q({args}) returns void {head} as $$\nbegin\n{body}\nend $$;"


@pytest.mark.parametrize(
    ("args", "body", "param"),
    [
        ("tbl text", "execute 'select * from ' || tbl;", "tbl"),
        ("n int, term varchar(40)", "EXECUTE 'select 1 where a = ''' || term || '''';", "term"),
        ("tbl text", "return query execute\n  'select * from '\n  || tbl\n  || ' limit 1';", "tbl"),
        ("tbl text", "execute format('select * from %s', tbl);", "tbl"),
        ("a text, b text", "execute format('select %I from %s', a, b);", "b"),
        ("a text, b text", "execute format('select %2$s from %1$I', a, b);", "b"),
        ("query text", "execute query;", "query"),
        ("IN tbl text DEFAULT 'x'", "execute 'select * from ' || tbl::text into n;", "tbl"),
        ("tbl text", "stmt := 'select * from ' || tbl;\nexecute stmt;", "tbl"),
        ("tbl text", "stmt := format('drop table %s', tbl);\nexecute stmt using 1;", "tbl"),
        ("tbl name", "execute 'analyze ' || tbl;", "tbl"),
    ],
)
def test_a_text_parameter_joined_into_executed_sql(args: str, body: str, param: str) -> None:
    assert _only("dynamic_sql", _fn(args, body)) == [
        f'function private.q: puts "{param}" into SQL it runs'
    ]


@pytest.mark.parametrize(
    ("args", "body"),
    [
        ("tbl text", "execute format('select * from %I', tbl);"),
        ("v text", "execute format('select * from t where a = %L', v);"),
        ("a text, b text", "execute format('select %1$I from t where a = %2$L', a, b);"),
        ("tbl text", "execute 'select * from ' || quote_ident(tbl);"),
        ("v text", "execute 'select 1 where a = ' || quote_literal(v) || quote_nullable(v);"),
        ("v text", "execute 'select * from t where a = $1' using v;"),
        ("v text", "execute 'select * from t where a = $1' into n using v;"),
        ("n integer", "execute 'select * from t limit ' || n;"),
        ("id uuid, at timestamptz", "execute 'select 1 where id = ''' || id || '''' || at;"),
        ("tbl regclass", "execute 'select * from ' || tbl;"),
        ("tbl text", "execute 'select * from fixed_table';"),
        ("tbl text", "execute format('select 100%% from t where a = %L', tbl);"),
        ("tbl text", "execute format('select %s from t', now());"),
        ("tbl text", "execute 'select * from ' || lower(tbl);"),  # wrapped: not decided here
        ("tbl text", "-- execute 'select * from ' || tbl;\nperform 1;"),
        ("tbl text", "/* execute 'x' || tbl; */ perform 1;"),
        ("tbl text", "raise notice 'execute ''select'' || tbl';"),
        ("tbl text", "perform 'select * from ' || tbl;"),  # joined, never run
        (
            "tbl text",
            "if tbl !~ '^[a-z_]+$' then raise exception 'bad'; end if;\n"
            "execute 'select * from ' || tbl;",
        ),
        (
            "col text",
            "if col not in ('name', 'created_at') then return; end if;\n"
            "execute 'select 1 order by ' || col;",
        ),
        ("col text", "if col = any(array['a','b']) then execute 'select ' || col; end if;"),
        ("tbl text", "create trigger t after insert on x for each row execute function f();"),
        ("tbl text", "grant execute on function f() to tbl;"),
    ],
)
def test_safe_or_undecided_dynamic_sql_is_left_alone(args: str, body: str) -> None:
    assert _only("dynamic_sql", _fn(args, body)) == []


def test_dynamic_sql_severity_line_and_language() -> None:
    body = "perform 1;\nexecute 'select * from ' || tbl;"
    (low,) = [p for p in _places(_fn("tbl text", body)) if p.kind == "dynamic_sql"]
    assert (low.severity, low.line) == ("info", 4)
    definer = _fn("tbl text", body, "language plpgsql security definer set search_path = ''")
    (high,) = [p for p in _places(definer) if p.kind == "dynamic_sql"]
    assert high.severity == "medium"
    # A plain SQL function has no EXECUTE of text; the word there means something else.
    assert _kinds(_fn("tbl text", "execute 'x' || tbl;", "language sql")) == []
    assert _kinds(_fn("tbl text", body), "drop function private.q;") == []


def test_text_params_reads_names_modes_defaults_and_types() -> None:
    args = (
        "IN a text, b int default 1, out c text, variadic d text[], e character varying(10), uuid"
    )
    assert sqldynamic.text_params(args) == ["a", "d", "e"]
    assert sqldynamic.text_params("\"Tbl\" text = 'x,y', n numeric(10, 2)") == ["tbl"]


# --- a view over a protected table (SF-SEC-752) -----------------------------------------------

VIEW = "create view public.all_notes as select id, body from public.notes;"


def test_view_over_a_protected_table() -> None:
    assert _only("view_no_invoker", NOTES + VIEW) == ["view all_notes: shows rows of notes"]
    assert _kinds(
        NOTES, VIEW.replace("public.all_notes", "all_notes").replace("public.notes", "notes")
    )
    assert _kinds(
        NOTES,
        "CREATE OR REPLACE VIEW public.v (a, b)\nAS\n  SELECT n.id, n.body\n"
        '  FROM "public"."notes" n;',
    ) == ["view_no_invoker"]
    assert _kinds(NOTES, VIEW.replace(" as ", " with (security_invoker = false) as ")) == [
        "view_no_invoker"
    ]
    joined = "create view public.v as select p.x from other p join public.notes n on n.id = p.id;"
    assert _kinds(NOTES, joined) == ["view_no_invoker"]
    # The table gets row-level security in a later migration: the view still shows its rows.
    table, rls = NOTES.strip().split("\n", 1)
    assert _kinds(table, VIEW, rls) == ["view_no_invoker"]


@pytest.mark.parametrize(
    "view",
    [
        VIEW.replace(" as ", " with (security_invoker = true) as "),
        VIEW.replace(" as ", " WITH (security_invoker=on) AS "),
        VIEW.replace(" as ", " with (security_barrier, security_invoker) as "),
        VIEW.replace(" as ", """ with ("security_invoker"='on') as """),
        VIEW + "\nalter view public.all_notes set (security_invoker = true);",
        VIEW + "\nALTER VIEW all_notes\n  SET (security_invoker = on);",
        VIEW + "\ndrop view if exists public.all_notes;",
        VIEW + "\nrevoke all on public.all_notes from anon, authenticated;",
        VIEW + "\nrevoke select on table public.all_notes from anon;",
        VIEW + "\nrevoke all on all tables in schema public from anon, authenticated;",
        VIEW.replace("public.all_notes", "private.all_notes"),
        VIEW.replace("create view", "create materialized view"),
        VIEW.replace("create view", "create temp view"),
        VIEW.replace(";", " where user_id = auth.uid();"),
        "create view public.v as select 'from public.notes' as words; -- from public.notes",
        "create view public.v as select * from public.other;",
        "set search_path = private;\ncreate view all_notes as select * from public.notes;",
    ],
)
def test_views_that_are_left_alone(view: str) -> None:
    assert _kinds(NOTES + view) == []
    assert _kinds(NOTES, view) == []


def test_view_follows_the_table_and_the_last_word_on_the_view() -> None:
    no_rls = "create table public.notes (id int, user_id uuid, body text);"
    assert _only("view_no_invoker", no_rls + VIEW) == []
    public_read = NOTES + "create policy everyone on public.notes for select using (true);"
    assert _kinds(public_read + VIEW) == []  # everyone may read the table anyway
    fixed = VIEW + "alter view public.all_notes set (security_invoker = true);"
    assert _kinds(NOTES, fixed, "alter view public.all_notes reset (security_invoker);") == [
        "view_no_invoker"
    ]
    reopened = (
        "revoke all on public.all_notes from anon;",
        "grant select on public.all_notes to anon;",
    )
    assert _kinds(NOTES + VIEW, *reopened) == ["view_no_invoker"]


# --- a policy that trusts user_metadata (SF-SEC-753) ------------------------------------------


@pytest.mark.parametrize(
    "rule",
    [
        "using ((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin')",
        "USING (\n  (SELECT auth.jwt())\n    -> 'user_metadata' ->> 'is_admin' = 'true'\n)",
        "using ((auth.jwt() #>> '{user_metadata,role}') = 'admin')",
        "for insert with check ((auth.jwt()->'user_metadata'->>'plan') = 'pro')",
        "using ((current_setting('request.jwt.claims', true)::json -> 'user_metadata' ->> 'r') = 'a')",
        "using ((select raw_user_meta_data ->> 'role' from auth.users where id = auth.uid()) = 'admin')",
    ],
)
def test_policy_that_reads_user_metadata(rule: str) -> None:
    sql = f'create policy "admins only" on public.notes {rule};'
    assert _only("policy_user_metadata", sql) == ['policy "admins only" on notes']


@pytest.mark.parametrize(
    "rule",
    [
        "using ((auth.jwt() -> 'app_metadata' ->> 'role') = 'admin')",
        "using ((select raw_app_meta_data ->> 'role' from auth.users where id = auth.uid()) = 'a')",
        "using ((auth.jwt() ->> 'role') = 'authenticated')",
        "using (auth.uid() = user_id)",
        "using (body <> 'user_metadata')",
        "using (body <> 'raw_user_meta_data' and auth.uid() = user_id)",
        "using (auth.uid() = user_id) -- auth.jwt() -> 'user_metadata'",
    ],
)
def test_policies_on_data_the_user_cannot_edit_are_left_alone(rule: str) -> None:
    assert _kinds(f'create policy "p" on public.notes {rule};') == []


def test_a_dropped_or_rewritten_metadata_policy_is_gone() -> None:
    bad = "create policy p on notes using ((auth.jwt() -> 'user_metadata' ->> 'r') = 'a');"
    good = "using ((auth.jwt() -> 'app_metadata' ->> 'r') = 'a')"
    assert _kinds(bad) == ["policy_user_metadata"]
    assert _kinds(bad, 'drop policy if exists "p" on public.notes;') == []
    assert _kinds(bad, "drop table public.notes cascade;") == []
    assert _kinds(bad, f"alter policy p on public.notes {good};") == []
    assert _kinds(bad, "alter policy p on notes to authenticated;") == ["policy_user_metadata"]
    made = f"create policy p on notes {good};"
    assert _kinds(made, "alter policy p on notes " + bad.split(" notes ")[1]) == [
        "policy_user_metadata"
    ]


# --- grants that let visitors change a table with no row-level security (SF-SEC-754) ----------

API = "create schema api;\ngrant usage on schema api to anon, authenticated;\n"
ORDERS = "create table api.orders (id int primary key, total int);\n"


@pytest.mark.parametrize(
    ("grant", "who"),
    [
        ("grant all on api.orders to anon;", "anyone may"),
        ("GRANT ALL PRIVILEGES ON TABLE api.orders\n  TO anon, authenticated;", "anyone may"),
        ('grant select, update, delete on "api"."orders" to anon;', "anyone may"),
        ("grant all on all tables in schema api to anon;", "anyone may"),
        ("grant truncate on api.orders to public;", "every database role, visitors included, may"),
    ],
)
def test_write_grant_on_a_table_without_row_level_security(grant: str, who: str) -> None:
    what = f"table api.orders: {who} change or delete its rows"
    assert _only("broad_grant", API + ORDERS + grant) == [what]
    assert _only("broad_grant", API, ORDERS, grant) == [what]


@pytest.mark.parametrize(
    "rest",
    [
        ORDERS
        + "grant all on api.orders to anon;\nalter table api.orders enable row level security;",
        ORDERS + "grant all on api.orders to anon;\nrevoke all on api.orders from anon;",
        ORDERS
        + "grant all on api.orders to anon;\nrevoke all on all tables in schema api from anon;",
        ORDERS + "grant all on api.orders to anon;\ndrop table api.orders;",
        ORDERS + "grant all on api.orders to service_role, authenticated, postgres;",
        ORDERS + "grant select on api.orders to anon;",
        ORDERS + "grant insert on api.orders to anon;",  # a public form: adds rows, changes none
        ORDERS + "grant select, update (total) on api.orders to anon;",  # one column
        ORDERS
        + "-- grant all on api.orders to anon;\ncomment on table api.orders is 'grant all to anon';",
        "grant all on api.orders to anon;",  # a table these files never create
        ORDERS + "grant all on all sequences in schema api to anon;",
        ORDERS
        + "grant all on schema api to anon;\ngrant execute on all functions in schema api to anon;",
        ORDERS + "grant admin to anon;",
    ],
)
def test_grants_that_are_left_alone(rest: str) -> None:
    assert _kinds(API + rest) == []


def test_grant_needs_a_way_into_the_schema_and_follows_order() -> None:
    grant = "grant all on all tables in schema api to anon;"
    assert _kinds("create schema api;" + ORDERS + grant) == []  # anon was never let into api
    assert _kinds(API + ORDERS, grant, "alter table api.orders enable row level security;") == []
    later = "alter default privileges in schema api grant all on tables to anon;"
    assert _kinds(API + later + ORDERS) == ["broad_grant"]
    assert _kinds(API + ORDERS + later) == []  # only covers tables made afterwards
    assert (
        _kinds(
            API
            + later
            + "alter default privileges in schema api revoke all on tables from anon;"
            + ORDERS
        )
        == []
    )


def test_a_public_table_is_reported_once() -> None:
    table = "create table public.orders (id int primary key, user_id uuid);\n"
    grant = "grant all on public.orders to anon;"
    named = [("a.sql", table + grant)]
    # No row-level security and never taken back: the table rule already says so.
    assert [p.kind for p in sqlpolicy.places(sqlpolicy.read(named))] == ["rls_off"]
    assert _kinds(table + grant) == []
    # Taken back from the API and then handed out again: the table rule is quiet, this one isn't.
    revoke = "revoke all on public.orders from anon, authenticated;\n"
    named = [("a.sql", table + revoke + grant)]
    assert sqlpolicy.places(sqlpolicy.read(named)) == []
    assert _only("broad_grant", table + revoke + grant) == [
        "table orders: anyone may change or delete its rows"
    ]
    assert _kinds(table + revoke + "grant select, insert on public.orders to anon;") == []


# --- a role that skips row-level security (SF-SEC-755) ----------------------------------------


@pytest.mark.parametrize(
    ("sql", "role", "level"),
    [
        ("create role reporter with login bypassrls;", "reporter", "info"),
        ("CREATE ROLE reporter\n  BYPASSRLS\n  LOGIN PASSWORD 'x';", "reporter", "info"),
        ('alter role "Reporter" with bypassrls;', "reporter", "info"),
        ("create user reporter bypassrls;", "reporter", "info"),
        ("alter user authenticator bypassrls;", "authenticator", "info"),
        ("alter role anon bypassrls;", "anon", "critical"),
        ("alter role authenticated with bypassrls;", "authenticated", "critical"),
    ],
)
def test_role_with_bypassrls(sql: str, role: str, level: str) -> None:
    (place,) = _places(sql)
    assert (place.kind, place.what, place.severity) == ("role_bypassrls", f"role {role}", level)


@pytest.mark.parametrize(
    "sql",
    [
        "create role reporter with login nobypassrls;",
        "create role reporter bypassrls;\nalter role reporter nobypassrls;",
        "create role reporter bypassrls;\ndrop role if exists reporter;",
        "alter role service_role with bypassrls;",
        "alter role postgres bypassrls;\nalter role supabase_admin bypassrls;",
        "create role reporter login password 'bypassrls';",
        "-- alter role anon bypassrls;\ncomment on role anon is 'never bypassrls';",
        "alter role reporter set search_path = public;",
    ],
)
def test_roles_that_are_left_alone(sql: str) -> None:
    assert _kinds(sql) == []
    first, _, rest = sql.partition("\n")
    assert _kinds(first, rest) == []


# --- the reader ---------------------------------------------------------------------------------


def test_statements_can_keep_function_bodies() -> None:
    sql = "create function f() returns void as $b$ begin perform 1; -- x;\nend $b$;\nselect 1;"
    assert [s for _, s in sqlpolicy.statements(sql)] == [
        "create function f() returns void as $$ $$",
        "select 1",
    ]
    kept = sqlpolicy.statements(sql, bodies=True)
    assert kept[0] == (1, sql.split(";\nselect")[0]) and kept[1] == (3, "select 1")


def test_nothing_to_look_at_is_not_a_pass() -> None:
    funcs = sqlfunctions.read([("a.sql", NOTES)])
    access = sqlaccess.read([("a.sql", NOTES)])
    tables = sqlpolicy.read([("a.sql", NOTES)])
    assert not any(sqlfunctions.seen(funcs).values())
    assert sqlaccess.seen(access, tables) == {
        "view_no_invoker": False,
        "policy_user_metadata": True,
        "broad_grant": False,
        "role_bypassrls": False,
    }


# --- the shape `supabase db dump` writes: every name quoted --------------------------------------

DUMP = """
SELECT pg_catalog.set_config('search_path', '', false);
CREATE OR REPLACE FUNCTION "public"."handle_new_user"() RETURNS "trigger"
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO ''
    AS $$ begin insert into public.profiles (id) values (new.id); return new; end; $$;
ALTER FUNCTION "public"."handle_new_user"() OWNER TO "postgres";
CREATE OR REPLACE FUNCTION "public"."is_member"("team" "uuid") RETURNS boolean
    LANGUAGE "sql" SECURITY DEFINER
    SET "search_path" TO 'public'
    AS $$ select exists (select 1 from members m where m.team = $1 and m.id = auth.uid()) $$;
CREATE TABLE IF NOT EXISTS "public"."notes" ("id" "uuid" NOT NULL, "user_id" "uuid");
ALTER TABLE "public"."notes" ENABLE ROW LEVEL SECURITY;
CREATE POLICY "own" ON "public"."notes" USING (("user_id" = "auth"."uid"()));
CREATE OR REPLACE VIEW "public"."my_notes" WITH ("security_invoker"='on') AS
 SELECT "notes"."id" FROM "public"."notes";
GRANT USAGE ON SCHEMA "public" TO "anon";
GRANT ALL ON FUNCTION "public"."handle_new_user"() TO "anon";
GRANT ALL ON FUNCTION "public"."is_member"("team" "uuid") TO "anon";
GRANT ALL ON TABLE "public"."notes" TO "anon";
GRANT ALL ON TABLE "public"."my_notes" TO "anon";
ALTER DEFAULT PRIVILEGES FOR ROLE "postgres" IN SCHEMA "public" GRANT ALL ON FUNCTIONS TO "anon";
ALTER DEFAULT PRIVILEGES FOR ROLE "postgres" IN SCHEMA "public" GRANT ALL ON TABLES TO "anon";
"""


def test_a_careful_project_dump_with_quoted_names_is_clean() -> None:
    assert _kinds(DUMP) == []
    funcs = sqlfunctions.read([("schema.sql", DUMP)])
    assert all(sqlfunctions.seen(funcs)[k] for k in ("definer_no_path", "definer_exposed"))


def test_the_same_dump_with_each_hole() -> None:
    assert _kinds(DUMP.replace("""    SET "search_path" TO ''\n""", "")) == ["definer_no_path"]
    assert _kinds(DUMP.replace("m.id = auth.uid()", "true")) == ["definer_exposed"]
    assert _kinds(DUMP.replace(""" WITH ("security_invoker"='on')""", "")) == ["view_no_invoker"]


def test_quoted_auth_helpers_are_recognised() -> None:
    quoted = """CREATE POLICY "p" ON "public"."notes" USING (((("auth"."jwt"() -> 'user_metadata'::"text") ->> 'role'::"text") = 'admin'::"text"));"""
    assert _kinds(quoted) == ["policy_user_metadata"]
    own = VIEW.replace(";", """ WHERE ("notes"."user_id" = "auth"."uid"());""")
    assert _kinds(NOTES + own) == []
