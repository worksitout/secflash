"""SF-SEC codes for what the repo's SQL files show beyond tables and policies (750 to 756, in the
700 "Code" subgroup): privileged database functions, views over protected tables, policies that
trust user_metadata, grants to visitors, roles that skip row-level security and SQL built inside a
function. They are the code-side twins of Supabase's live advisors (core.codes.cloud_supabase),
found before deploy and without a token. The words are ours; the facts come from the PostgreSQL
manual and Supabase's guides, linked on each code.
Uses: core.codes.model, core.codes.repo_rules (PREFIX), core.codes.stack_examples.
Used by: core.codes, worker.jobs.code_rules.
"""

from core.codes.model import Code, Preset, Snippet
from core.codes.repo_rules import PREFIX, SUPABASE_RLS
from core.codes.stack_examples import owasp_cs

S = ("code_scan",)
PG = "https://www.postgresql.org/docs/current/"
PG_FUNCTION = (
    "PostgreSQL: Writing security definer functions safely",
    PG + "sql-createfunction.html",
)
PG_VIEW = ("PostgreSQL: CREATE VIEW, security_invoker", PG + "sql-createview.html")
PG_GRANT = ("PostgreSQL: GRANT", PG + "sql-grant.html")
PG_ROLE = ("PostgreSQL: CREATE ROLE, BYPASSRLS", PG + "sql-createrole.html")
PG_DYNAMIC = ("PostgreSQL: Executing dynamic commands", PG + "plpgsql-statements.html")
SUPABASE_FUNCTIONS = (
    "Supabase: Database functions",
    "https://supabase.com/docs/guides/database/functions",
)

# Passes come from a scan that really read such SQL (worker.jobs.code_rules), not from `passed`.
REPO_SQL: list[Code] = [
    Code(
        "SF-SEC-750",
        "Privileged database function with no fixed search path, in your code",
        (PREFIX + "definer_no_path",),
        sources=S,
        preset=Preset(
            why="This function runs with the rights of whoever created it, usually the database "
            "owner, and it does not say which schemas its table and function names are looked "
            "up in. Someone who can create a table or function of the same name somewhere "
            "earlier on that list gets their own code run with the owner's rights.",
            steps=(
                "In a new migration, give the function an empty search path.",
                "Inside the function, write every table and function with its schema, like "
                "public.notes.",
            ),
            snippet=Snippet("SQL", "alter function public.my_function() set search_path = '';"),
            false_alarm="The search path was set in the dashboard or in a file that is not in "
            "this repo.",
            refs=(PG_FUNCTION, SUPABASE_FUNCTIONS),
        ),
        owasp=("A02",),
        cwe=(426,),
    ),
    Code(
        "SF-SEC-751",
        "Visitors can run a privileged database function, in your code",
        (PREFIX + "definer_exposed",),
        attack=("T1190",),
        sources=S,
        preset=Preset(
            why="This function sits in the public schema, so your API offers it to anyone with "
            "the anon key, and it runs with its creator's rights, which skips row-level "
            "security. PostgreSQL lets everyone run a new function until that right is taken "
            "away, and nothing in the function asks who is calling.",
            steps=(
                "In a new migration, take the right to run it away from public and anon, then "
                "give it to the roles that need it.",
                "Or move it to a schema your API does not expose.",
                "If visitors must call it, check auth.uid() inside before it reads or changes "
                "anything.",
            ),
            snippet=Snippet(
                "SQL (Supabase)",
                "revoke execute on function public.my_function from public, anon;\n"
                "grant execute on function public.my_function to authenticated;",
            ),
            false_alarm="The function is meant for visitors and returns only what everyone may "
            "see, or the right to run it was taken away in the dashboard or in a file that is "
            "not in this repo.",
            refs=(PG_FUNCTION, SUPABASE_RLS),
        ),
        owasp=("A01",),
        cwe=(732,),
    ),
    Code(
        "SF-SEC-752",
        "View shows a protected table without its row-level security, in your code",
        (PREFIX + "view_no_invoker",),
        attack=("T1213.006",),
        sources=S,
        preset=Preset(
            why="A view reads its tables with the rights of the view's owner unless it is told "
            "otherwise, so the row-level security on the table underneath is not applied to the "
            "person asking. Whoever can read this view sees every row the policies were meant "
            "to hold back.",
            steps=(
                "In a new migration, make the view use the caller's rights (PostgreSQL 15 or "
                "newer).",
                "On an older database, take the view away from anon and authenticated, or move "
                "it to a schema your API does not expose.",
            ),
            snippet=Snippet("SQL", "alter view public.my_view set (security_invoker = true);"),
            false_alarm="The view shows only columns or totals that are meant for everyone.",
            refs=(PG_VIEW, SUPABASE_RLS),
        ),
        owasp=("A01",),
        cwe=(863,),
    ),
    Code(
        "SF-SEC-753",
        "Policy trusts data users can edit, in your code",
        (PREFIX + "policy_user_metadata",),
        attack=("T1190",),
        sources=S,
        preset=Preset(
            why="This policy decides who gets in by reading user_metadata. Every signed-in user "
            "can change their own user_metadata from the browser, so anyone can write in the "
            "role or flag the policy looks for and pass the check.",
            steps=(
                "Keep roles and flags in app_metadata, which only your server can set, or in a "
                "table users cannot write.",
                "Rewrite the policy to read from there.",
            ),
            snippet=Snippet(
                "SQL (Supabase)",
                'create policy "admins read" on public.reports\n'
                "  for select to authenticated\n"
                "  using ((select auth.jwt() -> 'app_metadata' ->> 'role') = 'admin');",
            ),
            false_alarm="Rarely: only when the value decides nothing about who sees or changes "
            "a row.",
            refs=(SUPABASE_RLS, owasp_cs("Authorization")),
        ),
        owasp=("A01",),
        cwe=(639,),
    ),
    Code(
        "SF-SEC-754",
        "Visitors may change a table that has no row-level security, in your code",
        (PREFIX + "broad_grant",),
        attack=("T1190",),
        sources=S,
        preset=Preset(
            why="A grant in your SQL files gives anon, or every role at once, the right to "
            "change or delete rows of this table, and the files never turn row-level security "
            "on for it. Nothing then limits which rows: anyone with your project's anon key "
            "can rewrite or empty the table.",
            steps=(
                "Turn row-level security on for the table and add a policy for what visitors "
                "may do.",
                "Or take the grant back and give visitors only what they need.",
            ),
            snippet=Snippet(
                "SQL (Supabase)",
                "alter table api.orders enable row level security;\n"
                "revoke all on table api.orders from anon;",
            ),
            false_alarm="Row-level security was turned on in the dashboard or in a file that is "
            "not in this repo, or your API does not expose this schema.",
            refs=(PG_GRANT, SUPABASE_RLS),
        ),
        owasp=("A01",),
        cwe=(732,),
    ),
    Code(
        "SF-SEC-755",
        "Role that skips row-level security, in your code",
        (PREFIX + "role_bypassrls",),
        sources=S,
        preset=Preset(
            why="Your SQL files give this role BYPASSRLS. Every query run as it ignores every "
            "row-level security policy in the database, so whoever can sign in as this role, or "
            "switch to it, reads and changes all rows of all tables.",
            steps=(
                "Take the right away in a new migration.",
                "For work that has to skip the rules, use the service key, from your server only.",
            ),
            snippet=Snippet("SQL", "alter role my_role with nobypassrls;"),
            false_alarm="A role that only your server or a backup job signs in with, whose "
            "password never reaches the browser.",
            refs=(PG_ROLE, SUPABASE_RLS),
        ),
        owasp=("A02",),
        cwe=(269,),
    ),
    Code(
        "SF-SEC-756",
        "Database function builds SQL from its own input",
        (PREFIX + "dynamic_sql",),
        attack=("T1190",),
        sources=S,
        preset=Preset(
            why="This function joins a text it was called with into a command and then runs "
            "it. Whoever calls the function can put SQL of their own into that text, and it "
            "runs with the function's rights: the creator's, when the function is a privileged "
            "one.",
            steps=(
                "Pass values with USING and $1, $2 instead of joining them into the text.",
                "For a table or column name use format() with %I, and for a value %L.",
            ),
            snippet=Snippet(
                "SQL (PL/pgSQL)",
                "execute format('select count(*) from %I where owner = $1', table_name)\n"
                "  using owner_id;",
            ),
            false_alarm="The function checks the text against a fixed list before it uses it, "
            "or only your server can call it.",
            refs=(PG_DYNAMIC, owasp_cs("SQL_Injection_Prevention")),
        ),
        owasp=("A05",),
        cwe=(89,),
    ),
]
