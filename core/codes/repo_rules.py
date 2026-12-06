"""SF-SEC codes for the holes AI coding tools leave most often, read from the repo (721 to 727, in
the 700 "Code" subgroup): Supabase tables and policies from the SQL files, a service_role key in
code that reaches the browser, and route handlers with no login check, no payment-webhook
signature check or no rate limit. The words are ours. Where the repo can't prove the hole (a
protection may sit in another file or outside the repo) the text says "it looks like" and names
what could make it a false alarm.
Uses: core.codes.model, core.codes.stack_examples. Used by: core.codes, worker.jobs.code_rules.
"""

from core.codes.model import Code, Preset, Snippet
from core.codes.stack_examples import owasp_cs

PREFIX = "code.rule."
S = ("code_scan",)
SUPABASE_RLS = (
    "Supabase: Row Level Security",
    "https://supabase.com/docs/guides/database/postgres/row-level-security",
)
SUPABASE_KEYS = ("Supabase: API keys", "https://supabase.com/docs/guides/api/api-keys")
STRIPE_SIG = (
    "Stripe: Check the webhook signature",
    "https://docs.stripe.com/webhooks#verify-events",
)

# Their passes come from a scan that really read the matching files (worker.jobs.code_rules), not
# from `passed` here: a repo without a Supabase schema or without routes passed nothing.
REPO_RULES: list[Code] = [
    Code(
        "SF-SEC-721",
        "Supabase table without row-level security, in your code",
        (PREFIX + "rls_off",),
        attack=("T1190",),
        sources=S,
        preset=Preset(
            why="A table in the public schema is open to anyone who holds your project's anon "
            "key, and that key is in your site's code by design. Without row-level security "
            "on, they can read and often change every row. The SQL files in this repo never "
            "turn it on for this table.",
            steps=(
                "Turn row-level security on for the table in a new migration.",
                "Add a policy for each thing a signed-in user may do with their own rows.",
                "Check with the anon key that a request for the table now returns nothing.",
            ),
            snippet=Snippet(
                "SQL (Supabase)",
                "alter table public.notes enable row level security;\n\n"
                'create policy "owner reads" on public.notes\n'
                "  for select to authenticated\n"
                "  using ((select auth.uid()) = user_id);",
            ),
            false_alarm="You turned row-level security on in the dashboard or in a file that is "
            "not in this repo, or the table is hidden from the API (REVOKE from anon and "
            "authenticated, or a schema that isn't exposed).",
            refs=(SUPABASE_RLS, owasp_cs("Authorization")),
        ),
        owasp=("A01",),
        cwe=(862,),
    ),
    Code(
        "SF-SEC-722",
        "Supabase table with row-level security but no policy, in your code",
        (PREFIX + "rls_no_policy",),
        sources=S,
        preset=Preset(
            why="Row-level security is on and no policy lets anyone in, so the browser gets no "
            "rows at all. That is safe, but it usually means the feature is broken, and the "
            "quick fix people reach for is turning the protection off or writing a policy that "
            "lets everyone in.",
            steps=(
                "Write the policy that matches who should see or change these rows.",
                "If only your server touches this table, leave it as it is.",
            ),
            snippet=Snippet(
                "SQL (Supabase)",
                'create policy "owner reads" on public.notes\n'
                "  for select to authenticated\n"
                "  using ((select auth.uid()) = user_id);",
            ),
            false_alarm="Only your server uses this table, with the service key. Then no policy "
            "is the right setting.",
            refs=(SUPABASE_RLS,),
        ),
        owasp=("A06",),
        cwe=(862,),
    ),
    Code(
        "SF-SEC-723",
        "Supabase policy open to everyone, in your code",
        (PREFIX + "rls_open",),
        attack=("T1190",),
        sources=S,
        preset=Preset(
            why="A policy whose condition is always true lets anon or every signed-in user "
            "through, on a table that holds one user's rows. Row-level security is on, but "
            "this policy cancels it: one visitor can read, or change, another visitor's data.",
            steps=(
                "Replace the condition with one that ties the row to the user, like "
                "(select auth.uid()) = user_id.",
                "For rows that really are public, keep the open policy to select only, on a "
                "table with nothing private in it.",
            ),
            snippet=Snippet(
                "SQL (Supabase)",
                'create policy "owner updates" on public.notes\n'
                "  for update to authenticated\n"
                "  using ((select auth.uid()) = user_id)\n"
                "  with check ((select auth.uid()) = user_id);",
            ),
            false_alarm="The table is meant to be public to read (a read-only policy on shared "
            "content). A policy that is open for writes is rarely meant.",
            refs=(SUPABASE_RLS, owasp_cs("Authorization")),
        ),
        owasp=("A01",),
        cwe=(862,),
    ),
    Code(
        "SF-SEC-724",
        "Supabase service_role key in browser code, in your code",
        (PREFIX + "service_key_client",),
        attack=("T1552.001",),
        sources=S,
        preset=Preset(
            why="The service_role key skips every row-level security rule. Code that runs in "
            "the browser or inside a mobile app, or a variable that a framework copies into it "
            "(NEXT_PUBLIC_, VITE_, EXPO_PUBLIC_), hands that key to every visitor, and with it "
            "your whole database.",
            steps=(
                "Rotate the service_role key in the Supabase dashboard now: treat it as public.",
                "Keep it in a server-only variable (no NEXT_PUBLIC_ or VITE_ prefix) and use it "
                "only in server code: route handlers, server actions, edge functions.",
                "In the browser use the anon key with row-level security on.",
            ),
            snippet=Snippet(
                ".env",
                "SUPABASE_SERVICE_ROLE_KEY=...        # server only\n"
                "NEXT_PUBLIC_SUPABASE_ANON_KEY=...    # reaches the browser",
            ),
            false_alarm="Only for a file that is marked as client code but never runs there. "
            "A variable with a public prefix is sent to visitors every time.",
            refs=(SUPABASE_KEYS,),
        ),
        owasp=("A02",),
        cwe=(200,),
    ),
    Code(
        "SF-SEC-725",
        "Paid or private route with no login check",
        (PREFIX + "no_auth",),
        attack=("T1190",),
        sources=S,
        preset=Preset(
            why="It looks like this route calls a service you pay for or a private one, and "
            "nothing in it or in front of it checks who is asking. Anyone who finds the address "
            "can run up your AI or email bill, or use your database key, as often as they like.",
            steps=(
                "Check the signed-in user at the top of the handler and return 401 without one.",
                "Add a per-user limit on how often it can run.",
                "If it must be public (a contact form), limit it by address and send only to "
                "your own address.",
            ),
            snippet=Snippet(
                "Next.js (Supabase)",
                "const { data: { user } } = await supabase.auth.getUser()\n"
                "if (!user) return new Response('Unauthorized', { status: 401 })",
            ),
            false_alarm="The check is in code this scan can't link to the route (a helper with "
            "an unusual name, a gateway, or a platform rule), or the route is public on "
            "purpose.",
            refs=(owasp_cs("Authorization"),),
        ),
        owasp=("A01",),
        cwe=(306,),
    ),
    Code(
        "SF-SEC-726",
        "Payment webhook without a signature check",
        (PREFIX + "webhook_unsigned",),
        attack=("T1190",),
        sources=S,
        preset=Preset(
            why="It looks like this route takes payment events and never verifies that they "
            "came from the payment provider. Anyone can post a made-up 'paid' event to the "
            "address and get a plan, credits or an order marked paid without paying.",
            steps=(
                "Read the raw request body (not parsed JSON) and verify it with the provider's "
                "own function and your webhook secret before you act on it.",
                "Answer 400 when the check fails.",
            ),
            snippet=Snippet(
                "Stripe (Node)",
                "const event = stripe.webhooks.constructEvent(\n"
                "  await req.text(),\n"
                "  req.headers.get('stripe-signature')!,\n"
                "  process.env.STRIPE_WEBHOOK_SECRET!,\n)",
            ),
            false_alarm="The check lives in a library or a file this scan doesn't connect to the "
            "route.",
            refs=(STRIPE_SIG,),
        ),
        owasp=("A08",),
        cwe=(345,),
    ),
    Code(
        "SF-SEC-727",
        "Login route without a rate limit",
        (PREFIX + "no_rate_limit",),
        attack=("T1110",),
        sources=S,
        preset=Preset(
            why="It looks like nothing limits how fast someone can call this sign-in, sign-up, "
            "password-reset or one-time-code route. That makes password guessing, code guessing "
            "and mass emailing from your address easy. A limit set outside the repo (Supabase's "
            "own auth limits, a firewall in front of the app) can't be seen from the code.",
            steps=(
                "Limit attempts per address and per account, for example 5 a minute.",
                "Answer 429 when the limit is hit.",
                "If a firewall or Supabase already limits it, you can close this.",
            ),
            snippet=Snippet(
                "Next.js (Upstash)",
                "const limit = new Ratelimit({\n  redis: Redis.fromEnv(),\n"
                "  limiter: Ratelimit.slidingWindow(5, '1 m'),\n})\n"
                "const { success } = await limit.limit(ip)\n"
                "if (!success) return new Response('Too many tries', { status: 429 })",
            ),
            false_alarm="A limit set outside the code: Supabase's auth limits, Cloudflare or "
            "Vercel firewall rules, a gateway.",
            refs=(owasp_cs("Authentication"),),
        ),
        owasp=("A07",),
        cwe=(307,),
    ),
]
