"""SF-EXP codes for keys and tokens (300), with our preset text.
Uses: core.codes.exposure (the source tuples), core.codes.model. Used by: core.codes,
exposure_pages (_DUMP, the 400 backup codes share it).
"""

from core.codes.exposure import FILES, VISIT
from core.codes.model import Code, Preset, Snippet

_DUMP = Preset(
    why="A backup or database dump on the web server can be downloaded by anyone who guesses "
    "the name, and bots try these names all day.",
    steps=(
        "Delete the file from the web folder now.",
        "Keep backups outside the folder the web server serves.",
        "If it held user data or passwords, treat them as leaked.",
    ),
)

EXPOSURE_KEYS: list[Code] = [
    # 300 Keys and tokens
    Code(
        "SF-EXP-301",
        "Secret key in public JavaScript",
        ("keys.",),
        attack=("T1552",),
        passed="No secret keys in pages or scripts",
        sources=("js_checks",),
        catch_all=True,
        preset=Preset(
            why="Anyone who opens the site can read this key and use it as you: to send mail, "
            "charge cards or read your data, depending on the service.",
            steps=(
                "Revoke the key at the provider and create a new one.",
                "Move the call that needs it to your server; the browser only talks to your "
                "server.",
                "Keys meant for the browser (publishable keys) are fine: ignore those with a "
                "reason.",
            ),
            examples=(
                Snippet(
                    ".env (Next.js)",
                    "STRIPE_SECRET_KEY=...                   # server only\n"
                    "NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY=...  # reaches the browser",
                ),
            ),
            false_alarm="Publishable keys (Stripe pk_, Supabase anon or sb_publishable_) are "
            "meant for the browser.",
        ),
        owasp=("A07",),
        cwe=(798,),
    ),
    Code(
        "SF-EXP-302",
        "Token in public JavaScript",
        ("keys.jwt.",),
        attack=("T1552",),
        sources=("js_checks",),
        owasp=("A07",),
        cwe=(798,),
        preset=Preset(
            why="A token (JWT) sits in a script anyone can download. Its payload was decoded to "
            "judge it: a Supabase service_role key skips every database rule, and a login or "
            "admin token can be replayed until it expires.",
            steps=(
                "Rotate or revoke the token now (Supabase: the API keys page of the project "
                "settings).",
                "Keep server keys on the server; browsers get short-lived tokens after login, "
                "in an HttpOnly cookie.",
                "Check the build only bundles public variables (NEXT_PUBLIC_, VITE_) and no "
                "server ones.",
            ),
            examples=(
                Snippet(
                    ".env (Next.js)",
                    "SUPABASE_SERVICE_ROLE_KEY=...      # server only\n"
                    "NEXT_PUBLIC_SUPABASE_ANON_KEY=...  # reaches the browser",
                ),
            ),
            false_alarm="An expired token can't be replayed, but it still shows the build ships "
            "values it shouldn't.",
            refs=(("Supabase: API keys", "https://supabase.com/docs/guides/api/api-keys"),),
        ),
    ),
    Code(
        "SF-EXP-303",
        "Supabase anon key",
        ("keys.supabase-anon",),
        sources=("js_checks",),
        preset=Preset(
            why="The Supabase anon (publishable) key is meant to be in the browser. It is only "
            "safe when Row Level Security is on for every table, with policies that return only "
            "the rows each user may see.",
            steps=(
                "Check every table in exposed schemas has RLS on (Supabase dashboard, or ALTER "
                "TABLE ... ENABLE ROW LEVEL SECURITY).",
                "Write policies for the anon and authenticated roles.",
                "SF-EXP-213 tests whether your tables answer without login.",
            ),
            snippet=Snippet(
                "SQL (Supabase)",
                "alter table public.profiles enable row level security;",
            ),
            false_alarm="Expected on every Supabase app: this is a reminder, not a leak.",
            refs=(
                ("Supabase: API keys", "https://supabase.com/docs/guides/api/api-keys"),
                (
                    "Supabase: Row Level Security",
                    "https://supabase.com/docs/guides/database/postgres/row-level-security",
                ),
            ),
        ),
    ),
    Code(
        "SF-EXP-304",
        "Secret key in the page",
        ("re.dom_secret_key",),
        attack=("T1552",),
        passed="No secret keys in the page",
        sources=VISIT,
        preset=Preset(
            why="The key is written into the HTML every visitor gets, so anyone can copy it.",
            steps=(
                "Revoke the key and create a new one.",
                "Keep it on the server; never pass it to the page or its initial state.",
            ),
        ),
        owasp=("A07",),
        cwe=(798,),
    ),
    Code(
        "SF-EXP-305",
        "Tokens in the page",
        ("re.dom_tokens",),
        attack=("T1552",),
        passed="Tokens in the page are public-only",
        sources=VISIT,
        owasp=("A07",),
        preset=Preset(
            why="A token (JWT) is written into the HTML served to logged-out visitors. "
            "Depending on what it is, anyone who views the page source can act as that user or "
            "admin, or skip your database rules.",
            steps=(
                "Rotate or revoke the token now.",
                "Issue tokens only after login, in an HttpOnly cookie, never in page HTML.",
                "If a cached page hands one user's token to everyone, stop caching pages for "
                "logged-in users (Cache-Control: private).",
            ),
            false_alarm="A key meant to be public (like a Supabase anon key) is fine; the "
            "evidence says which kind was found.",
            refs=(("Supabase: API keys", "https://supabase.com/docs/guides/api/api-keys"),),
        ),
    ),
    Code(
        "SF-EXP-306",
        "Public keys in the page",
        ("re.dom_public_keys",),
        sources=VISIT,
        preset=Preset(
            why="These keys are meant to be public (Firebase web config, Supabase anon key, "
            "Google Maps or Mapbox public tokens, Stripe publishable keys). Each is only safe "
            "if the setting it depends on is right.",
            steps=(
                "Firebase and Supabase: security rules and Row Level Security on every table.",
                "Google and Mapbox keys: restrict them to your websites and to the APIs you "
                "use, so others can't run up your bill.",
                "Nothing needs removing from the page.",
            ),
            false_alarm="Not a leak in itself: once the settings above are checked, ignore it "
            "with a reason.",
            refs=(
                (
                    "Google Maps: API security",
                    "https://developers.google.com/maps/api-security-best-practices",
                ),
                ("Supabase: API keys", "https://supabase.com/docs/guides/api/api-keys"),
            ),
        ),
    ),
    Code(
        "SF-EXP-307",
        "Environment file readable",
        ("exposed.env",),
        attack=("T1552.001",),
        passed="No .env file on the site",
        sources=FILES,
        preset=Preset(
            why="An .env file usually holds database passwords and API keys. Bots request "
            "/.env on every site they find.",
            steps=(
                "Delete it from the web folder, or block dotfiles at the web server.",
                "Rotate every password and key it held: assume they are leaked.",
            ),
            # Keeps /.well-known reachable: certificate renewals (ACME) use it.
            snippet=Snippet("nginx", "location ~ /\\.(?!well-known/) { deny all; return 404; }"),
        ),
        owasp=("A01",),
    ),
    Code(
        "SF-EXP-308",
        "Config backup readable",
        ("exposed.wp_config_php_bak",),
        attack=("T1552.001",),
        sources=FILES,
        preset=_DUMP,
        owasp=("A01",),
        cwe=(530,),
    ),
]
