"""Tests for the code scan's hole-finding rules (worker.jobs.code_rules): Supabase tables and
policies read from SQL, a service_role key that reaches the browser, a route with no login check,
a payment webhook with no signature check and a login route with no rate limit. Two sample repos
in tests/fixtures/code_rules: `leaky` must flag every kind, `careful` is realistic correct code
that must flag none. Smaller cases are written into a temp folder. Also: one issue per kind per
file, the codes, that only names we build are stored, and that an unread file closes nothing.

Uses: worker.jobs.code_rules, core.codes. Used by: pytest.
"""

import json
from pathlib import Path

import pytest

from core.codes import resolve
from worker.jobs import code_rules
from worker.jobs.code_rules import browserkeys, facts, handlers, signals, sqlpolicy

FIXTURES = Path(__file__).parent / "fixtures" / "code_rules"
REPO, SHA = "me/app", "abc123def4567890"
SQL = "supabase/migrations/001.sql"
SQL_KINDS = {
    "definer_no_path": "SF-SEC-750",
    "definer_exposed": "SF-SEC-751",
    "view_no_invoker": "SF-SEC-752",
    "policy_user_metadata": "SF-SEC-753",
    "broad_grant": "SF-SEC-754",
    "role_bypassrls": "SF-SEC-755",
    "dynamic_sql": "SF-SEC-756",
}


def _repo(root: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root


def _scan(root: Path) -> code_rules.RuleScan:
    return code_rules.scan(root, REPO, SHA, [], [])


def _kinds(res: code_rules.RuleScan) -> set[tuple[str, str]]:
    """(kind, file) of every problem; passes are left out."""
    return {
        (f.check_id.removeprefix("code.rule."), f.evidence["file"])
        for f in res.findings
        if f.severity != "ok"
    }


# --- the two sample repos -------------------------------------------------------------------


def test_the_leaky_repo_flags_every_kind() -> None:
    res = _scan(FIXTURES / "leaky")
    assert _kinds(res) == {
        ("rls_off", SQL.replace("001", "20240101000000_init")),
        ("rls_no_policy", SQL.replace("001", "20240101000000_init")),
        ("rls_open", SQL.replace("001", "20240101000000_init")),
        ("service_key_client", "app/dashboard/page.tsx"),
        ("no_auth", "app/api/chat/route.ts"),
        ("no_auth", "server/index.js"),
        ("no_auth", "api/main.py"),
        ("webhook_unsigned", "app/api/stripe/webhook/route.ts"),
        ("no_rate_limit", "app/api/auth/login/route.ts"),
        ("no_rate_limit", "server/index.js"),
        ("no_rate_limit", "api/main.py"),
        *((kind, SQL.replace("001", "20240201000000_functions")) for kind in SQL_KINDS),
    }
    assert not res.unread and res.status.startswith("ran: 8 files, 3 tables, 7 handlers, 18 found")
    assert not [f for f in res.findings if f.severity == "ok"]  # nothing passed: every kind found


def test_the_careful_repo_flags_nothing_and_passes_every_kind() -> None:
    res = _scan(FIXTURES / "careful")
    assert _kinds(res) == set(), [f.summary for f in res.findings if f.severity != "ok"]
    assert {f.check_id.removeprefix("code.rule.") for f in res.findings} == set(code_rules.KINDS)
    assert all(f.severity == "ok" and f.location == REPO for f in res.findings)


def test_codes_severity_wording_and_evidence() -> None:
    res = _scan(FIXTURES / "leaky")
    by = {(f.check_id.removeprefix("code.rule."), f.evidence["file"]): f for f in res.findings}
    expected = {
        "rls_off": "SF-SEC-721",
        "rls_no_policy": "SF-SEC-722",
        "rls_open": "SF-SEC-723",
        "service_key_client": "SF-SEC-724",
        "no_auth": "SF-SEC-725",
        "webhook_unsigned": "SF-SEC-726",
        "no_rate_limit": "SF-SEC-727",
        **SQL_KINDS,
    }
    for (kind, _), f in by.items():
        code = resolve(f.check_id, "code")
        assert code.code == expected[kind]
        assert f.title.startswith(code.name) and f.fix and f.location.endswith(f"#{kind}")
        assert f.evidence["link"].startswith(f"https://github.com/{REPO}/blob/{SHA}/")
        # Heuristics say so; proven things don't.
        guess = kind in ("no_auth", "webhook_unsigned", "no_rate_limit")
        assert ("looks like" in f.summary) == guess, kind
    sql = "supabase/migrations/20240101000000_init.sql"
    assert by["rls_off", sql].severity == "medium"
    assert by["rls_off", sql].evidence["lines"] == [2]
    assert by["rls_off", sql].evidence["found"] == ["table notes (it has a user_id column)"]
    assert by["rls_no_policy", sql].severity == "info"
    assert by["rls_open", sql].evidence["found"] == [
        'policy "everyone" on invoices: lets anyone read and change every row'
    ]
    assert by["rls_open", sql].evidence["lines"] == [15]
    assert by["no_auth", "app/api/chat/route.ts"].severity == "medium"
    assert by["no_auth", "app/api/chat/route.ts"].evidence["lines"] == [7]
    assert by["no_rate_limit", "api/main.py"].severity == "info"
    assert by["service_key_client", "app/dashboard/page.tsx"].evidence["found"] == [
        "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY is copied into the browser bundle"
    ]
    assert "in your code" in resolve("code.rule.rls_off").name
    more = "supabase/migrations/20240201000000_functions.sql"
    assert {k: (by[k, more].severity, by[k, more].evidence["lines"]) for k in SQL_KINDS} == {
        "definer_no_path": ("info", [2]),
        "definer_exposed": ("medium", [2]),
        "view_no_invoker": ("medium", [19]),
        "policy_user_metadata": ("medium", [22]),
        "broad_grant": ("medium", [29]),
        "role_bypassrls": ("critical", [31]),
        "dynamic_sql": ("info", [14]),
    }
    assert by["dynamic_sql", more].evidence["found"] == [
        'function find_rows: puts "table_name" into SQL it runs'
    ]
    assert by["broad_grant", more].evidence["found"] == [
        "table reports.monthly: anyone may change or delete its rows"
    ]


def test_only_names_we_build_are_stored() -> None:
    res = _scan(FIXTURES / "leaky")
    stored = json.dumps([f.model_dump() for f in res.findings])
    for needle in ("gpt-4o-mini", "process.env", "apiKey", "createClient(", "event.type"):
        assert needle not in stored


# --- Supabase SQL ---------------------------------------------------------------------------


def _tables(sql: str) -> dict[str, sqlpolicy.Table]:
    return sqlpolicy.read([("a.sql", sql)])


def _what(sql: str) -> list[tuple[str, str]]:
    return [(p.kind, p.what) for p in sqlpolicy.places(_tables(sql))]


def test_statements_ignore_comments_strings_and_function_bodies() -> None:
    sql = (
        "-- create table public.a (x int);\n"
        "/* create table public.b (x int); */\n"
        "create table public.c (note text default 'a;b', user_id uuid);\n"
        "create function f() returns void as $body$ begin perform 1; end $body$ language plpgsql;\n"
        "alter table public.c enable row level security;"
    )
    got = sqlpolicy.statements(sql)
    assert [line for line, _ in got] == [3, 4, 5]
    assert set(_tables(sql)) == {"c"} and _tables(sql)["c"].rls


def test_a_table_with_rls_on_and_owner_policies_is_clean() -> None:
    sql = """
    create table public.notes (id uuid primary key, user_id uuid not null);
    alter table public.notes enable row level security;
    create policy "own" on public.notes for all to authenticated
      using ((select auth.uid()) = user_id) with check ((select auth.uid()) = user_id);
    """
    assert _what(sql) == []


@pytest.mark.parametrize(
    "policy",
    [
        'create policy "x" on public.notes for update using (true);',
        'create policy "x" on public.notes for delete to authenticated using (true);',
        'create policy "x" on public.notes for insert with check (true);',
        'create policy "x" on public.notes for all using (1 = 1);',
        "create policy \"x\" on public.notes using (auth.role() = 'authenticated');",
        'create policy "x" on public.notes for update to anon using ((true));',
        'create policy "x" on public.notes for all to public using (true);',
    ],
)
def test_policies_open_to_everyone_on_a_user_table(policy: str) -> None:
    sql = (
        "create table public.notes (id int, user_id uuid);"
        "alter table public.notes enable row level security;" + policy
    )
    assert [k for k, _ in _what(sql)] == ["rls_open"]


@pytest.mark.parametrize(
    "policy",
    [
        'create policy "x" on public.notes for update using ((select auth.uid()) = user_id);',
        'create policy "x" on public.notes as restrictive for all using (true);',
        'create policy "x" on public.notes for all to service_role using (true);',
        'create policy "x" on public.notes for update using (user_id is not null);',
        'create policy "x" on public.notes for update to authenticated using (is_member(org_id));',
    ],
)
def test_policies_that_are_not_open(policy: str) -> None:
    sql = (
        "create table public.notes (id int, user_id uuid);"
        "alter table public.notes enable row level security;" + policy
    )
    assert _what(sql) == []


def test_read_everything_is_flagged_only_on_a_table_that_looks_private() -> None:
    def sql(table: str) -> str:
        return (
            f"create table public.{table} (id int, user_id uuid);"
            f"alter table public.{table} enable row level security;"
            f'create policy "r" on public.{table} for select using (true);'
        )

    assert [k for k, _ in _what(sql("messages"))] == ["rls_open"]
    assert [k for k, _ in _what(sql("posts"))] == []
    # A table with no owner column is a shared table: its policies are not judged.
    shared = (
        "create table public.orders (id int);alter table public.orders enable row level security;"
    )
    assert _what(shared + 'create policy "w" on public.orders for all using (true);') == []


def test_rls_off_no_policy_and_the_ways_a_table_is_covered() -> None:
    assert _what("create table public.t (id int);") == [("rls_off", "table t")]
    assert [
        k
        for k, _ in _what(
            "create table public.t (id int); alter table public.t enable row level security;"
        )
    ] == ["rls_no_policy"]
    base = "create table public.t (id int); alter table public.t enable row level security;"
    with_policy = base + 'create policy "p" on public.t for select using (true);'
    assert _what(with_policy) == []
    assert [k for k, _ in _what(with_policy + 'drop policy "p" on public.t;')] == ["rls_no_policy"]
    off_again = base + "alter table public.t disable row level security;"
    assert [k for k, _ in _what(off_again)] == ["rls_off"]
    # Hidden from the API, dropped, in another schema, or a migrations bookkeeping table.
    assert (
        _what("create table public.t (id int); revoke all on public.t from anon, authenticated;")
        == []
    )
    assert _what("create table public.t (id int); revoke all on table public.t from anon;") != []
    assert _what("create table public.t (id int); drop table public.t;") == []
    assert _what("create table private.t (id int);") == []
    assert _what("create table public._prisma_migrations (id int);") == []
    closed = "create table public.t (id int); revoke all on all tables in schema public from anon, authenticated;"
    assert _what(closed) == []


def test_columns_added_later_count_and_state_follows_file_order() -> None:
    files = [
        ("001.sql", "create table public.t (id int);"),
        ("002.sql", "alter table public.t add column if not exists user_id uuid;"),
        ("003.sql", "alter table only public.t enable row level security;"),
        ("004.sql", 'create policy "all" on public.t for update using (true);'),
    ]
    (place,) = sqlpolicy.places(sqlpolicy.read(files))
    assert place.kind == "rls_open" and place.file == "004.sql" and place.line == 1
    assert sqlpolicy.read(list(reversed(files))).keys() == {"t"}  # order is by file name


def test_sql_that_is_not_about_supabase_is_left_alone(tmp_path: Path) -> None:
    prisma = 'create table "User" (id int, user_id int);'
    _repo(tmp_path, {"prisma/migrations/1/migration.sql": prisma})
    assert _scan(tmp_path).findings == []
    _repo(tmp_path, {"db/schema.sql": prisma + " -- grants for anon"})
    assert [f.check_id for f in _scan(tmp_path).findings if f.severity != "ok"] == [
        "code.rule.rls_off"
    ]


# --- the service_role key in browser code ---------------------------------------------------


def test_public_prefixed_service_key_in_env_and_code(tmp_path: Path) -> None:
    _repo(
        tmp_path,
        {
            ".env.example": "# VITE_SERVICE_ROLE_KEY=old\nVITE_SUPABASE_SERVICE_ROLE_KEY=\nSUPABASE_SERVICE_ROLE_KEY=\n",
            "src/admin.ts": "const key = import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY // admin\n",
            "src/ok.ts": "// the service_role key must stay on the server\nconst a = 1\n",
        },
    )
    res = _scan(tmp_path)
    assert _kinds(res) == {
        ("service_key_client", ".env.example"),
        ("service_key_client", "src/admin.ts"),
    }
    env = next(f for f in res.findings if f.evidence["file"] == ".env.example")
    assert env.evidence["lines"] == [2]


def test_use_client_and_components_but_not_server_files(tmp_path: Path) -> None:
    _repo(
        tmp_path,
        {
            "app/a/page.tsx": '"use client"\nconst k = createClient(u, process.env.SUPABASE_SERVICE_ROLE_KEY)\n',
            "app/b/page.tsx": "// header\n'use client'\nconst k = createClient(u, serviceRoleKey)\n",
            "src/Card.vue": "<script>const k = createClient(u, serviceRoleKey)</script>\n",
            "app/c/page.tsx": "const k = createClient(u, process.env.SUPABASE_SERVICE_ROLE_KEY)\n",  # a server component
            "app/d/actions.ts": "'use server'\nconst k = createClient(u, process.env.SUPABASE_SERVICE_ROLE_KEY)\n",
            "lib/e.ts": "import 'server-only'\nconst k = createClient(u, process.env.SUPABASE_SERVICE_ROLE_KEY)\n",
            "app/f/page.test.tsx": '"use client"\nconst k = createClient(u, serviceRoleKey)\n',
        },
    )
    got = {f for kind, f in _kinds(_scan(tmp_path)) if kind == "service_key_client"}
    assert got == {"app/a/page.tsx", "app/b/page.tsx", "src/Card.vue"}


def test_a_vite_app_src_folder_counts_only_in_a_vite_app(tmp_path: Path) -> None:
    mention = "export const admin = createClient(url, serviceRoleKey)\n"
    _repo(tmp_path, {"src/admin.ts": mention, "src/server/job.ts": mention})
    assert _kinds(_scan(tmp_path)) == set()  # no Vite here: src/ could be a server's
    _repo(tmp_path, {"package.json": '{"devDependencies": {"vite": "^5.0.0"}}'})
    assert _kinds(_scan(tmp_path)) == {("service_key_client", "src/admin.ts")}
    assert browserkeys.strip_comments("a // b\nc /* d\ne */ f\nhttp://x") == "a \nc \n f\nhttp://x"


# --- routes: no login check -----------------------------------------------------------------


def _units(rel: str, text: str) -> list[handlers.Unit]:
    return handlers.units(rel, text)


def _flags(files: dict[str, str], tmp_path: Path) -> list[tuple[str, str]]:
    _repo(tmp_path, files)
    return sorted(
        (f.check_id.removeprefix("code.rule."), f.evidence["file"])
        for f in _scan(tmp_path).findings
        if f.severity != "ok"
    )


AI_ROUTE = (
    "import OpenAI from 'openai'\nconst openai = new OpenAI()\n"
    "export async function POST(req) {\n%s  const r = await openai.chat.completions.create({})\n"
    "  return Response.json(r)\n}\n"
)


@pytest.mark.parametrize(
    "check",
    [
        "  const { data: { user } } = await supabase.auth.getUser()\n  if (!user) return new Response('no', { status: 401 })\n",
        "  const session = await getServerSession(authOptions)\n",
        "  const { userId } = await auth()\n",
        "  const user = await currentUser()\n",
        "  const { user } = await validateRequest()\n",
        "  const token = req.headers.get('authorization')\n",
        "  await requireUser(req)\n",
        "  if (!(await canUseAI(req))) return new Response('no')\n",
        "  const decoded = jwt.verify(token, secret)\n",
        "  const id = await verifyIdToken(token)\n",
    ],
)
def test_a_login_check_in_the_handler_clears_it(check: str, tmp_path: Path) -> None:
    assert _flags({"app/api/ai/route.ts": AI_ROUTE % check}, tmp_path) == []
    (tmp_path / "app/api/ai/route.ts").write_text(AI_ROUTE % "", encoding="utf-8")
    assert _flags({}, tmp_path) == [("no_auth", "app/api/ai/route.ts")]


def test_what_counts_as_paid_or_private(tmp_path: Path) -> None:
    def route(body: str, head: str = "") -> str:
        return (
            f"{head}export async function POST(req) {{\n{body}\n  return Response.json({{}})\n}}\n"
        )

    cases = {
        "app/api/a/route.ts": route(
            "  await resend.emails.send({ to: body.email, subject: 'hi' })",
            "import { Resend } from 'resend'\n",
        ),
        "app/api/b/route.ts": route("  await stripe.refunds.create({ charge: id })"),
        "app/api/c/route.ts": route(
            "  await admin.from('t').insert({ a: 1 })",
            "const admin = createClient(url, process.env.SUPABASE_SERVICE_ROLE_KEY)\n",
        ),
        "app/api/d/route.ts": route(
            "  const r = await generateText({ model, prompt })",
            "import { generateText } from 'ai'\n",
        ),
        "app/api/e/route.ts": route(
            "  const r = await client.messages.create({})",
            "import Anthropic from '@anthropic-ai/sdk'\n",
        ),
    }
    flagged = {f for kind, f in _flags(cases, tmp_path) if kind == "no_auth"}
    assert flagged == set(cases)
    quiet = {
        # a contact form sends to the owner; a guest checkout; public by path; no paid call
        "app/api/f/route.ts": route(
            "  await resend.emails.send({ to: process.env.OWNER, subject: 'x' })",
            "import { Resend } from 'resend'\n",
        ),
        "app/api/g/route.ts": route("  await stripe.checkout.sessions.create({})"),
        "app/api/contact/route.ts": route("  await openai.chat.completions.create({})"),
        "app/api/h/route.ts": route("  await db.insert(x)"),
        "app/api/i/route.ts": route("  const r = await twilio.messages.create({})"),
        "app/api/j/route.ts": route("  const r = await generateText({})"),  # no "ai" import
    }
    (tmp_path / "app").rename(tmp_path / "old")
    assert [k for k, _ in _flags(quiet, tmp_path) if k == "no_auth"] == []


def test_a_middleware_matcher_that_covers_the_path_clears_it(tmp_path: Path) -> None:
    route = {"app/api/chat/route.ts": AI_ROUTE % ""}
    mw = (
        "import { NextResponse } from 'next/server'\n"
        "export async function middleware(req) {\n"
        "  const { data: { user } } = await supabase.auth.getUser()\n"
        "  if (!user) return NextResponse.redirect(new URL('/login', req.url))\n}\n"
        "export const config = { matcher: [%s] }\n"
    )
    assert _flags({**route, "middleware.ts": mw % "'/dashboard/:path*'"}, tmp_path) == [
        ("no_auth", "app/api/chat/route.ts")
    ]
    assert _flags({"middleware.ts": mw % "'/api/:path*', '/dashboard/:path*'"}, tmp_path) == []
    assert _flags({"middleware.ts": mw % "'/((?!_next/static|favicon.ico).*)'"}, tmp_path) == []
    assert _flags({"middleware.ts": mw % "'/((?!api|_next/static).*)'"}, tmp_path) == [
        ("no_auth", "app/api/chat/route.ts")
    ]
    # A middleware that only changes language says nothing about the user.
    i18n = "import { NextResponse } from 'next/server'\nexport function middleware(r) { return NextResponse.next() }\n"
    assert _flags({"middleware.ts": i18n}, tmp_path) == [("no_auth", "app/api/chat/route.ts")]
    # The Supabase helper that lives in lib/ is not the app's middleware.
    helper = "import { NextResponse } from 'next/server'\nexport async function updateSession(r) { await supabase.auth.getUser() }\n"
    (tmp_path / "middleware.ts").unlink()
    assert _flags({"lib/supabase/middleware.ts": helper}, tmp_path) == [
        ("no_auth", "app/api/chat/route.ts")
    ]


def test_matcher_patterns() -> None:
    m = facts._matches
    assert (
        m("/api/:path*", "/api/chat") and m("/api/:path*", "/api") and not m("/api/:path*", "/apix")
    )
    assert m("/dashboard", "/dashboard") and not m("/dashboard", "/dashboard/x")
    assert m("/(api|trpc)(.*)", "/api/chat") and not m("/(api|trpc)(.*)", "/about")
    assert m("/((?!_next|favicon.ico).*)", "/api/x") and not m(
        "/((?!_next|favicon.ico).*)", "/_next/a"
    )
    assert m("/users/:id", "/users/{id}") and not m("/broken(", "/broken(")


def test_express_and_fastapi_mounts_cover_their_routes(tmp_path: Path) -> None:
    server = (
        "const express = require('express')\nconst app = express()\n"
        "%s"
        "app.post('/api/ask', async (req, res) => { await openai.chat.completions.create({}) })\n"
    )
    assert _flags({"server.js": server % ""}, tmp_path) == [("no_auth", "server.js")]
    assert _flags({"server.js": server % "app.use(requireAuth)\n"}, tmp_path) == []
    assert _flags({"server.js": server % "app.use(rateLimit({ max: 3 }))\n"}, tmp_path) == [
        ("no_auth", "server.js")
    ]
    assert _flags({"server.js": server % "app.use('/api', apiRouter)\n"}, tmp_path) == [
        ("no_auth", "server.js")
    ]
    api = (
        "from fastapi import APIRouter, Depends\nrouter = APIRouter(%s)\n\n\n"
        '@router.post("/ask")\nasync def ask(body: dict):\n'
        "    return client.chat.completions.create(model='m')\n"
    )
    (tmp_path / "server.js").unlink()
    assert _flags({"api.py": api % ""}, tmp_path) == [("no_auth", "api.py")]
    assert _flags({"api.py": api % "dependencies=[Depends(get_current_user)]"}, tmp_path) == []
    app = "from fastapi import FastAPI\napp = FastAPI()\napp.include_router(router, dependencies=[Depends(verify_token)])\n"
    assert _flags({"api.py": api % "", "main.py": app}, tmp_path) == []


def test_fastapi_handler_is_cut_at_the_next_function(tmp_path: Path) -> None:
    text = (
        "from fastapi import APIRouter, Depends\nrouter = APIRouter()\n\n\n"
        '@router.post("/safe")\nasync def safe(\n    body: dict,\n    user=Depends(get_current_user),\n):\n'
        "    return client.chat.completions.create(model='m')\n\n\n"
        '@router.post("/open")\nasync def open_one(body: dict):\n'
        "    return client.chat.completions.create(model='m')\n"
    )
    us = _units("api.py", text)
    assert [(u.method, u.path, u.line) for u in us] == [("POST", "/safe", 5), ("POST", "/open", 13)]
    assert "get_current_user" in us[0].text and "get_current_user" not in us[1].text


def test_next_file_is_cut_per_exported_method() -> None:
    text = (
        "export async function GET(req) {\n  const u = await auth()\n  return Response.json(u)\n}\n\n"
        "export async function POST(req) {\n  return Response.json(await openai.chat.completions.create({}))\n}\n"
    )
    us = _units("app/api/x/route.ts", text)
    assert [(u.method, u.path, u.line) for u in us] == [("GET", "/api/x", 1), ("POST", "/api/x", 6)]
    assert signals.AUTH.search(us[0].text) and not signals.AUTH.search(us[1].text)


def test_auth_words_do_not_match_author_or_sessions() -> None:
    assert not signals.AUTH.search(
        "const author = post.author\nstripe.checkout.sessions.create({})"
    )
    assert signals.AUTH.search("const { user } = await supabase.auth.getUser()")


@pytest.mark.parametrize(
    ("text", "found"),
    [
        ("await resend.emails.send({ to: email })", True),
        ("await resend.emails.send({ to: req.body.to })", True),
        ("await resend.emails.send({ to: 'me@example.com' })", False),
        ("await resend.emails.send({ to: process.env.ADMIN_EMAIL })", False),
        ("await resend.emails.send({ to: ADMIN_EMAIL })", False),
        ("await resend.emails.send(message)", False),  # recipient unknown: left alone
    ],
)
def test_email_counts_only_when_the_recipient_comes_from_the_request(
    text: str, found: bool
) -> None:
    got = signals.sensitive_calls(text, text, python=False)
    assert bool(got) is found


# --- webhooks -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("rel", "text"),
    [
        (
            "app/api/webhooks/stripe/route.ts",
            "import Stripe from 'stripe'\nexport async function POST(r) { return ok(await r.json()) }\n",
        ),
        (
            "app/api/lemon/route.ts",
            "// Lemon Squeezy\nexport async function POST(r) { const e = await r.json(); if (e.meta.event_name === 'order_created') grant(e) }\n",
        ),
        (
            "pages/api/paddle-webhook.ts",
            "import { Paddle } from '@paddle/paddle-node-sdk'\nexport default async function handler(req, res) { res.end() }\n",
        ),
        (
            "supabase/functions/pay/index.ts",
            "Deno.serve(async (req) => { const e = await req.json(); if (e.type === 'checkout.session.completed') { /* stripe */ grant(e) } return new Response('ok') })\n",
        ),
    ],
)
def test_a_webhook_that_never_checks_its_signature(rel: str, text: str, tmp_path: Path) -> None:
    assert ("webhook_unsigned", rel) in _flags({rel: text}, tmp_path)


@pytest.mark.parametrize(
    ("rel", "text"),
    [
        (
            "app/api/webhooks/stripe/route.ts",
            "import Stripe from 'stripe'\nexport async function POST(r) { stripe.webhooks.constructEvent(b, s, k) }\n",
        ),
        (
            "app/api/lemon/webhook/route.ts",
            "import crypto from 'node:crypto'\nexport async function POST(r) { const h = crypto.createHmac('sha256', s); /* lemonsqueezy x-signature */ }\n",
        ),
        (
            "pages/api/paddle-webhook.ts",
            "export default async function handler(req, res) { paddle.webhooks.unmarshal(body, secret, sig) /* paddle */ }\n",
        ),
        (
            "webhook.py",
            "from fastapi import APIRouter\nimport stripe\nrouter = APIRouter()\n\n@router.post('/webhook')\nasync def hook(request):\n    event = stripe.Webhook.construct_event(p, h, s)\n",
        ),
        (
            "app/api/stripe/webhook/route.ts",
            "import { verifyStripeWebhook } from '@/lib/pay'\nexport async function POST(r) { await verifyStripeWebhook(r) }\n",
        ),
        (
            "app/api/webhooks/clerk/route.ts",
            "import { Webhook } from 'svix'\nexport async function POST(r) { new Webhook(s).verify(b, h) }\n",
        ),
        (
            "app/api/webhooks/github/route.ts",
            "export async function POST(r) { return ok() }\n",
        ),  # not a payment provider
        ("app/api/stripe/checkout/route.ts", "export async function GET(r) { return ok() }\n"),
    ],
)
def test_a_webhook_with_a_check_or_not_a_payment_one_is_left_alone(
    rel: str, text: str, tmp_path: Path
) -> None:
    assert [k for k, _ in _flags({rel: text}, tmp_path) if k == "webhook_unsigned"] == []


# --- rate limits ----------------------------------------------------------------------------


LOGIN = "export async function POST(req) {\n  const { email, password } = await req.json()\n%s  return ok()\n}\n"


@pytest.mark.parametrize(
    "path",
    [
        "app/api/login/route.ts",
        "app/api/auth/sign-up/route.ts",
        "app/api/forgot-password/route.ts",
        "app/api/otp/verify-code/route.ts",
        "app/api/auth/reset-password/route.ts",
    ],
)
def test_login_routes_without_a_limit(path: str, tmp_path: Path) -> None:
    assert _flags({path: LOGIN % ""}, tmp_path) == [("no_rate_limit", path)]


def test_what_counts_as_a_limit(tmp_path: Path) -> None:
    path = "app/api/login/route.ts"
    for limiter in (
        "  await ratelimit.limit(ip)\n",
        "  if (tooMany(ip)) return new Response('x', { status: 429 })\n",
        "  const { success } = await arcjet.protect(req)\n",
    ):
        assert _flags({path: LOGIN % limiter}, tmp_path) == []
    (tmp_path / path).write_text(LOGIN % "", encoding="utf-8")
    assert _flags({}, tmp_path) == [("no_rate_limit", path)]
    # A rule file in the repo, or a middleware that limits the path.
    assert (
        _flags(
            {"vercel.json": '{"routes":[{"src":"/api/login","mitigate":{"action":"challenge"}}]}'},
            tmp_path,
        )
        == []
    )
    (tmp_path / "vercel.json").unlink()
    mw = "import { Ratelimit } from '@upstash/ratelimit'\nimport { NextResponse } from 'next/server'\nexport async function middleware(r) { await limit.limit(ip) }\nexport const config = { matcher: ['/api/:path*'] }\n"
    assert _flags({"middleware.ts": mw}, tmp_path) == []


def test_only_posting_to_a_login_route_and_only_login_words(tmp_path: Path) -> None:
    page = "export async function GET(req) {\n  return render('login with password')\n}\n"
    assert _flags({"app/api/login/route.ts": page}, tmp_path) == []
    plain = "export async function POST(req) {\n  return ok()\n}\n"  # nothing about credentials
    assert _flags({"app/api/login/route.ts": plain}, tmp_path) == []


def test_server_actions_that_start_a_login(tmp_path: Path) -> None:
    action = "'use server'\nexport async function login(form) {\n  const { error } = await supabase.auth.signInWithPassword(form)\n%s}\n"
    got = _flags({"app/login/actions.ts": action % ""}, tmp_path)
    assert got == [("no_rate_limit", "app/login/actions.ts")]
    assert (
        _flags({"app/login/actions.ts": action % "  await ratelimit.limit(ip)\n"}, tmp_path) == []
    )


# --- the scan -------------------------------------------------------------------------------


def test_one_issue_per_kind_per_file_lists_every_place(tmp_path: Path) -> None:
    text = (
        "import OpenAI from 'openai'\nconst openai = new OpenAI()\n"
        "export async function POST(r) { return openai.chat.completions.create({}) }\n"
        "export async function PUT(r) { return openai.chat.completions.create({}) }\n"
    )
    _repo(tmp_path, {"app/api/x/route.ts": text})
    (f,) = [f for f in _scan(tmp_path).findings if f.severity != "ok"]
    assert f.title.endswith("(2 places)") and f.evidence["places"] == 2
    assert f.evidence["lines"] == [3, 4] and len(f.evidence["found"]) == 2


def test_a_file_it_could_not_read_closes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _repo(tmp_path, {"app/api/a/route.ts": AI_ROUTE % "", "supabase/migrations/1.sql": "select 1;"})
    big = tmp_path / "app/api/big/route.ts"
    big.parent.mkdir(parents=True)
    big.write_text("x" * 600_000, encoding="utf-8")
    res = _scan(tmp_path)
    assert res.unread == {"app/api/big/route.ts"} and "1 not readable" in res.status
    assert [f.severity for f in res.findings] == ["medium"]  # the finding, but no pass
    assert res.keep_open("code.rule.no_auth", {"file": "app/api/big/route.ts"})
    assert not res.keep_open("code.rule.no_auth", {"file": "app/api/a/route.ts"})
    assert not res.keep_open("code.secret.x", {"file": "app/api/big/route.ts"})  # not ours


def test_scope_installed_packages_and_symlinks(tmp_path: Path) -> None:
    for rel in (
        "app/api/a/route.ts",
        "node_modules/pkg/app/api/a/route.ts",
        "examples/app/api/a/route.ts",
    ):
        _repo(tmp_path, {rel: AI_ROUTE % ""})
    got = {
        f.evidence["file"] for f in code_rules.scan(tmp_path, REPO, SHA, [], ["examples"]).findings
    }
    assert got == {"app/api/a/route.ts"}
    outside = tmp_path.parent / f"{tmp_path.name}-outside.ts"
    outside.write_text(AI_ROUTE % "", encoding="utf-8")
    try:
        (tmp_path / "app/api/link").mkdir()
        (tmp_path / "app/api/link/route.ts").symlink_to(outside)
    except OSError:
        pytest.skip("symlinks not allowed here")
    assert code_rules.scan(tmp_path, REPO, SHA, [], ["examples"]).unread == {
        "app/api/link/route.ts"
    }


def test_an_empty_repo_says_nothing(tmp_path: Path) -> None:
    res = _scan(tmp_path)
    assert res.findings == [] and res.status.startswith(
        "ran: 0 files, 0 tables, 0 handlers, 0 found"
    )


def test_a_file_that_opens_with_many_comments_is_read_quickly() -> None:
    """A vendored script with a run of block comments at the top and no "use server" once took
    minutes: the regex tried every later comment end. It must stay linear."""
    import time

    text = "".join(f"/* note {n} */\n" for n in range(40)) + "var a = 1; /* x */\n" * 400
    start = time.monotonic()
    assert handlers.units("src/static/vendor.js", text) == []
    assert time.monotonic() - start < 2
    action = "/* licence */\n// a line\n'use server'\nexport async function go() {}\n"
    assert handlers._USE_SERVER.match(action)
