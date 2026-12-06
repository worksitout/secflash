"""SF codes for Supabase's security advisors (SF-CLD-5xx), with our preset text. The advisors are
open-ended, so each kind we know has a code, matched on its name in cloud.supabase.<name>.<key>,
and any other falls to the catch-all SF-CLD-599 with Supabase's own words on the finding. Names
checked on 2026-11-07 against splinter.sql and Supabase's advisor, password and MFA docs.
Uses: core.codes.model. Used by: core.codes.
"""

from core.codes.model import Code, Preset, Snippet

ADVISORS_REF = ("Supabase: advisors", "https://supabase.com/docs/guides/observability/advisors")
RLS_REF = (
    "Supabase: row level security",
    "https://supabase.com/docs/guides/database/postgres/row-level-security",
)
PASSWORD_REF = (
    "Supabase: password security",
    "https://supabase.com/docs/guides/auth/password-security",
)
MFA_REF = ("Supabase: multi-factor auth", "https://supabase.com/docs/guides/auth/auth-mfa")
BUCKETS_REF = (
    "Supabase: storage buckets",
    "https://supabase.com/docs/guides/storage/buckets/fundamentals",
)

ACCESS = ("A01",)  # OWASP Top 10:2025 Broken Access Control
MISCONFIG = ("A02",)  # Security Misconfiguration
MISSING_AUTHZ = 862  # CWE: missing authorization

ENABLE_RLS = Snippet("SQL", "alter table public.orders enable row level security;")
OPEN_ADVISOR = "Open the project's Security Advisor in Supabase and find this item."
RECHECK = "Run the check on the Cloud page to confirm."
ON_PURPOSE = "If so, mark it as expected so it stops showing."


def _kind(
    number: int,
    name: str,
    kinds: tuple[str, ...],
    preset: Preset,
    owasp: tuple[str, ...] = (),
    cwe: tuple[int, ...] = (),
    attack: tuple[str, ...] = (),
) -> Code:
    match = tuple(f"cloud.supabase.{k}." for k in kinds)
    return Code(f"SF-CLD-{number}", name, match, owasp=owasp, cwe=cwe, attack=attack, preset=preset)


SUPABASE: tuple[Code, ...] = (
    _kind(
        501,
        "Public table without row level security",
        ("rls_disabled_in_public",),
        Preset(
            why="A table in the public schema has no row level security, so anyone with your "
            "project's address can read or change it. The public key ships in your frontend, so "
            "it doesn't keep anyone out.",
            steps=(
                "Turn on row level security for the table.",
                "Add policies for who may read and write which rows.",
                "Try the table with the public key to confirm it answers as you expect.",
            ),
            snippet=ENABLE_RLS,
            false_alarm="A table meant for everyone, such as a price list, still needs RLS with "
            "a read-only policy. One only your server uses can move out of the public schema.",
            refs=(RLS_REF, ADVISORS_REF),
        ),
        ACCESS,
        (MISSING_AUTHZ,),
        attack=("T1213.006",),
    ),
    _kind(
        502,
        "Policies written but row level security off",
        ("policy_exists_rls_disabled",),
        Preset(
            why="This table has policies, but row level security is off, so none of them apply. "
            "The table looks protected in the dashboard and isn't.",
            steps=(
                "Turn on row level security for the table.",
                "Check that the policies still say what you meant.",
                RECHECK,
            ),
            snippet=ENABLE_RLS,
            false_alarm="Rarely. Only a table no API role can reach is safe like this.",
            refs=(RLS_REF, ADVISORS_REF),
        ),
        ACCESS,
        (MISSING_AUTHZ,),
    ),
    _kind(
        503,
        "Row level security on with no policy",
        ("rls_enabled_no_policy",),
        Preset(
            why="Row level security is on but no policy exists, so the API returns nothing from "
            "this table. That's safe, but a feature using it may fail without a clear error.",
            steps=(
                "Decide who should reach the table through the API.",
                "Add a policy for them, or leave it locked if only your server uses it.",
            ),
            false_alarm="A table only your server reaches, with the service role, is fine "
            "locked: mark it as expected.",
            refs=(RLS_REF, ADVISORS_REF),
        ),
    ),
    _kind(
        504,
        "Sensitive columns readable through the API",
        ("sensitive_columns_exposed",),
        Preset(
            why="A table with columns that look sensitive can be reached through the API without "
            "row level security. Names like password or token are what Supabase looks for.",
            steps=(
                OPEN_ADVISOR,
                "Turn on row level security for the table and add policies.",
                "Move columns that never need the API into a schema it can't reach.",
            ),
            false_alarm="It goes by column names, so a harmless column with a telling name can "
            "set it off.",
            refs=(RLS_REF, ADVISORS_REF),
        ),
        ACCESS,
        (MISSING_AUTHZ,),
        attack=("T1213.006",),
    ),
    _kind(
        505,
        "View exposes your auth users",
        ("auth_users_exposed",),
        Preset(
            why="A view shows data from auth.users to API roles, which can leak your users' "
            "emails and account details. Views usually skip the table's own protections.",
            steps=(
                OPEN_ADVISOR,
                "Remove the view from the API, or drop the columns that identify people.",
                "If the app needs user details, keep a separate profile table with policies.",
            ),
            false_alarm="Rarely. Check who can reach the view before you mark it as expected.",
            refs=(ADVISORS_REF,),
        ),
        ACCESS,
        (200,),
        attack=("T1213.006",),
    ),
    _kind(
        506,
        "View runs with its creator's rights",
        ("security_definer_view",),
        Preset(
            why="This view runs with its creator's rights, so it goes around row level security "
            "for whoever queries it. Tables that look protected can be read through it.",
            steps=(
                OPEN_ADVISOR,
                "Make the view use the caller's rights.",
                RECHECK,
            ),
            snippet=Snippet("SQL", "alter view public.my_view set (security_invoker = on);"),
            false_alarm="A view that only shows data meant for everyone may be on purpose. "
            + ON_PURPOSE,
            refs=(ADVISORS_REF,),
        ),
        ACCESS,
    ),
    _kind(
        507,
        "Policy trusts data users can edit",
        ("rls_references_user_metadata",),
        Preset(
            why="A policy reads user_metadata, which every signed-in user can change for "
            "themselves. Someone can edit their own metadata to pass the check.",
            steps=(
                OPEN_ADVISOR,
                "Base the policy on app_metadata or a table only your server can write.",
                RECHECK,
            ),
            false_alarm="Rarely. It's only fine if the value decides nothing about access.",
            refs=(RLS_REF, ADVISORS_REF),
        ),
        ACCESS,
        (639,),
    ),
    _kind(
        508,
        "Policy that always says yes",
        ("rls_policy_always_true", "permissive_rls_policy"),
        Preset(
            why="A policy uses a condition that's always true, so row level security is on but "
            "lets everyone through. It looks safe in the dashboard and isn't.",
            steps=(
                OPEN_ADVISOR,
                "Replace the condition with a real one, such as the row's owner.",
                "Limit the policy to the roles and actions that need it.",
            ),
            false_alarm="A read-only policy on data meant for everyone may be on purpose. "
            + ON_PURPOSE,
            refs=(RLS_REF, ADVISORS_REF),
        ),
        ACCESS,
        attack=("T1213.006",),
    ),
    _kind(
        509,
        "Visitors can run a privileged function",
        ("anon_security_definer_function_executable",),
        Preset(
            why="Anyone without a login can call this function, and it runs with its creator's "
            "rights. A bug or an unchecked input in it can go around row level security.",
            steps=(
                OPEN_ADVISOR,
                "Revoke execute from anon, or make the function use the caller's rights.",
                "If it has to stay public, check every input inside it.",
            ),
            snippet=Snippet("SQL", "revoke execute on function public.my_function from anon;"),
            false_alarm="A small public function you've reviewed may be on purpose. " + ON_PURPOSE,
            refs=(ADVISORS_REF,),
        ),
        ACCESS,
    ),
    _kind(
        510,
        "Any user can run a privileged function",
        ("authenticated_security_definer_function_executable",),
        Preset(
            why="Every signed-in user can call this function, and it runs with its creator's "
            "rights. With open sign-up, that can mean anyone.",
            steps=(
                OPEN_ADVISOR,
                "Revoke execute from authenticated, or make it use the caller's rights.",
                "If it has to stay callable, check inside it who is calling.",
            ),
            snippet=Snippet(
                "SQL", "revoke execute on function public.my_function from authenticated;"
            ),
            false_alarm="A function that checks the caller itself may be on purpose. " + ON_PURPOSE,
            refs=(ADVISORS_REF,),
        ),
        ACCESS,
    ),
    _kind(
        511,
        "Function with no fixed search path",
        ("function_search_path_mutable",),
        Preset(
            why="This function has no fixed search path, so what it calls can depend on who runs "
            "it. Someone who can create objects could get their own version called instead.",
            steps=(
                "Set an empty search path on the function.",
                "Write every table and function inside it with its schema name.",
            ),
            snippet=Snippet("SQL", "alter function public.my_function() set search_path = '';"),
            false_alarm="Low risk when nobody but you can create objects, but it's a quick fix.",
            refs=(ADVISORS_REF,),
        ),
        MISCONFIG,
        (426,),
    ),
    _kind(
        512,
        "Queue open through the API",
        ("insecure_queue_exposed_in_api",),
        Preset(
            why="A queue can be reached through the API without protection, so anyone could read "
            "or add jobs. Jobs often hold private data or start work on your side.",
            steps=(
                OPEN_ADVISOR,
                "Turn on row level security for the queue's table, or take it out of the API.",
                RECHECK,
            ),
            false_alarm="Rarely. Check who can reach it before you mark it as expected.",
            refs=(ADVISORS_REF,),
        ),
        ACCESS,
        (MISSING_AUTHZ,),
    ),
    _kind(
        513,
        "Materialized view readable through the API",
        ("materialized_view_in_api",),
        Preset(
            why="API roles can read this materialized view, and row level security can't apply "
            "to one. Whatever it holds is open to them even if the source tables are protected.",
            steps=(
                "Move it to a schema the API doesn't serve, or revoke select from anon and "
                "authenticated.",
                "If the app needs it, reach it through a function that checks the caller.",
            ),
            false_alarm="A view of data meant for everyone may be on purpose. " + ON_PURPOSE,
            refs=(ADVISORS_REF,),
        ),
        ACCESS,
    ),
    _kind(
        514,
        "Foreign table readable through the API",
        ("foreign_table_in_api",),
        Preset(
            why="API roles can read this foreign table, and row level security can't apply to "
            "one. The data it pulls from elsewhere is open to them.",
            steps=(
                "Move it to a schema the API doesn't serve, or revoke select from anon and "
                "authenticated.",
                "If the app needs it, reach it through a function that checks the caller.",
            ),
            false_alarm="A foreign table of data meant for everyone may be on purpose. "
            + ON_PURPOSE,
            refs=(ADVISORS_REF,),
        ),
        ACCESS,
    ),
    _kind(
        515,
        "Public bucket lets anyone list its files",
        ("public_bucket_allows_listing",),
        Preset(
            why="Anyone can list what's in this public storage bucket, not just open files they "
            "have a link to. That hands out every file name, including ones you never linked.",
            steps=(
                "Open the bucket's policies in Supabase Storage.",
                "Remove the select policy that lets everyone list the bucket.",
                "Public files still open by their direct link without that policy.",
            ),
            false_alarm="A bucket meant to be browsed, such as a public media library, can stay "
            "as it is.",
            refs=(BUCKETS_REF, ADVISORS_REF),
        ),
        ACCESS,
        attack=("T1530",),
    ),
    _kind(
        516,
        "Table names visible to anyone over GraphQL",
        ("pg_graphql_anon_table_exposed",),
        Preset(
            why="Visitors with no login can see this table in the GraphQL schema. Row level "
            "security still decides what they can read, but they learn what tables and columns "
            "you have.",
            steps=(
                "Revoke select from anon if visitors don't need the table.",
                "If you don't use GraphQL, turn off the pg_graphql extension.",
            ),
            false_alarm="If the frontend reads this table without a login, this is how it works. "
            + ON_PURPOSE,
            refs=(ADVISORS_REF,),
        ),
        MISCONFIG,
    ),
    _kind(
        517,
        "Table names visible to any user over GraphQL",
        ("pg_graphql_authenticated_table_exposed",),
        Preset(
            why="Every signed-in user can see this table in the GraphQL schema. Row level "
            "security still decides what they can read, but they learn what tables and columns "
            "you have.",
            steps=(
                "Revoke select from authenticated if users don't need the table.",
                "If you don't use GraphQL, turn off the pg_graphql extension.",
            ),
            false_alarm="If your app reads this table for signed-in users, this is how it works. "
            + ON_PURPOSE,
            refs=(ADVISORS_REF,),
        ),
        MISCONFIG,
    ),
    _kind(
        518,
        "Extension installed in the public schema",
        ("extension_in_public",),
        Preset(
            why="This extension sits in the public schema, so the API can show what it adds. "
            "Keeping extensions in their own schema leaves less for anyone to reach.",
            steps=("Move it to a separate schema.", RECHECK),
            snippet=Snippet(
                "SQL",
                "create schema if not exists extensions;\n"
                "alter extension my_extension set schema extensions;",
            ),
            false_alarm="Some extensions can't be moved once installed. Then mark it as expected.",
            refs=(ADVISORS_REF,),
        ),
        MISCONFIG,
    ),
    _kind(
        519,
        "Extension behind its default version",
        ("extension_versions_outdated",),
        Preset(
            why="This extension isn't on the version Supabase ships as the default, so it may "
            "lack fixes. Extensions run inside your database with its rights.",
            steps=(
                OPEN_ADVISOR,
                "Back up, then update the extension.",
                RECHECK,
            ),
            snippet=Snippet("SQL", "alter extension my_extension update;"),
            false_alarm="If you pinned this version on purpose, check its release notes, then "
            "mark it as expected.",
            refs=(ADVISORS_REF,),
        ),
        ("A03",),
        (1395,),
    ),
    _kind(
        520,
        "Column type blocks Postgres upgrades",
        ("unsupported_reg_types",),
        Preset(
            why="A column uses a reg* type that Postgres upgrades can't carry over, so this can "
            "block your next upgrade. Staying on an old version means going without its fixes.",
            steps=(
                OPEN_ADVISOR,
                "Change the column to a plain type such as text or oid.",
                RECHECK,
            ),
            false_alarm="It does no harm today; it matters on the day you upgrade.",
            refs=(ADVISORS_REF,),
        ),
    ),
    _kind(
        521,
        "Foreign key blocks Supabase Auth upgrades",
        ("fkey_to_auth_unique",),
        Preset(
            why="A foreign key points at a unique constraint inside the auth schema, which can "
            "block Supabase Auth upgrades. Auth fixes then can't reach your project.",
            steps=(
                OPEN_ADVISOR,
                "Point the foreign key at the primary key of auth.users instead.",
                RECHECK,
            ),
            false_alarm="It does no harm today; it matters when Auth changes that constraint.",
            refs=(ADVISORS_REF,),
        ),
    ),
    _kind(
        522,
        "Anonymous sign-ins may reach user data",
        ("auth_allow_anonymous_sign_ins",),
        Preset(
            why="Anonymous users get the authenticated role, so policies written for real users "
            "can let them in too. Anyone can make such a user without an email or password.",
            steps=(
                "Check the policies that use the authenticated role.",
                "Exclude anonymous users where it matters, with the is_anonymous claim.",
                "If you don't use anonymous sign-ins, turn them off under Authentication.",
            ),
            false_alarm="If you use anonymous sign-ins and your policies check for them, this is "
            "fine: mark it as expected.",
            refs=(ADVISORS_REF,),
        ),
        ("A07",),
    ),
    _kind(
        523,
        "Leaked password protection is off",
        ("auth_leaked_password_protection",),
        Preset(
            why="Users can sign up with passwords already seen in data breaches, which are the "
            "first ones attackers try. Supabase can refuse them by checking HaveIBeenPwned.",
            steps=(
                "In Supabase, open the Auth settings for passwords.",
                "Turn on leaked password protection.",
                RECHECK,
            ),
            false_alarm="It needs a paid plan, so on the Free plan the warning stays. If nobody "
            "signs in with a password, it doesn't apply.",
            refs=(PASSWORD_REF,),
        ),
        ("A07",),
        (521,),
        attack=("T1110.004",),
    ),
    _kind(
        524,
        "Too few multi-factor options",
        ("auth_insufficient_mfa_options",),
        Preset(
            why="Your project offers too few second factors for users to protect their accounts. "
            "A stolen password is then all it takes to get in.",
            steps=(
                "In Supabase, open the Auth settings for multi-factor.",
                "Turn on an app-based code (TOTP), and another factor if you can.",
                "Offer it in your app's account settings.",
            ),
            false_alarm="If your app signs people in through a provider that handles the second "
            "step, this may not matter.",
            refs=(MFA_REF,),
        ),
        ("A07",),
        (308,),
    ),
    Code(
        "SF-CLD-599",
        "Other Supabase advisor",
        ("cloud.supabase.",),
        catch_all=True,
        preset=Preset(
            why="Supabase's own advisor flagged something we have no code for yet. The finding "
            "carries Supabase's words and its fix, and each kind keeps its own row.",
            steps=(
                OPEN_ADVISOR,
                "Follow the fix on the finding, or the link Supabase gives.",
                RECHECK,
            ),
            false_alarm="Supabase's advisors can't know what you meant to do: some findings are "
            "on purpose. " + ON_PURPOSE,
            refs=(ADVISORS_REF,),
        ),
    ),
)
