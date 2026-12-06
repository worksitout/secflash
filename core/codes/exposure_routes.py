"""SF-EXP codes for routes and endpoints (200), with our preset text.
Uses: core.codes.exposure (the source tuples), core.codes.model.
Used by: core.codes.
"""

from core.codes.exposure import FILES, PROBE, STATIC
from core.codes.model import Code, Preset, Snippet

EXPOSURE_ROUTES: list[Code] = [
    # 200 Routes and endpoints
    Code(
        "SF-EXP-201",
        "Private-looking routes named in your JavaScript",
        ("re.hidden_routes",),
        passed="No admin routes named in public scripts",
        sources=STATIC,
        preset=Preset(
            why="Knowing a route exists is only a problem if the route trusts the visitor. "
            "Attackers try every admin route they can find.",
            steps=(
                "Open each route while logged out and confirm it redirects to login or returns "
                "401/403.",
                "Check the API calls behind those pages also verify the session on the server, "
                "not only in the page.",
            ),
        ),
    ),
    Code(
        "SF-EXP-202",
        "Internal or staging addresses in your JavaScript",
        ("re.internal_urls",),
        passed="No internal or staging addresses in scripts",
        sources=STATIC,
        preset=Preset(
            why="Internal and staging hosts are usually less protected than production. Naming "
            "them in public code gives attackers a softer target.",
            steps=(
                "Read the API address from a build-time environment variable per environment.",
                "Make sure staging and internal hosts need a login or VPN.",
            ),
        ),
        owasp=("A01",),
        cwe=(497,),
    ),
    Code(
        "SF-EXP-203",
        "GraphQL introspection on",
        ("re.graphql_introspection",),
        passed="No GraphQL introspection",
        sources=PROBE,
        preset=Preset(
            why="Introspection hands out the full map of your API: every type, field and "
            "mutation, including the ones the app never shows.",
            steps=("Turn introspection off in production in your GraphQL server's settings.",),
            examples=(
                Snippet(
                    "Apollo Server",
                    "new ApolloServer({ typeDefs, resolvers, introspection: false })\n"
                    "// it is already off when NODE_ENV=production",
                ),
            ),
            false_alarm="An API published for other developers may keep introspection on on "
            "purpose; then make sure every resolver checks access.",
        ),
        owasp=("A02",),
    ),
    Code(
        "SF-EXP-204",
        "API description public",
        ("re.openapi_public",),
        passed="No public API description",
        sources=PROBE,
        preset=Preset(
            why="A public OpenAPI or Swagger file lists every endpoint and parameter, which "
            "saves an attacker the work of finding them.",
            steps=(
                "Serve the API docs only to logged-in staff, or not at all in production.",
                "If the API is meant to be public, make sure every endpoint checks access.",
            ),
            examples=(
                Snippet(
                    "FastAPI",
                    "app = FastAPI(openapi_url=None)  # also turns off /docs and /redoc",
                ),
            ),
        ),
    ),
    Code(
        "SF-EXP-205",
        "Debug pages reachable",
        ("re.debug_endpoints",),
        passed="No debug endpoints",
        sources=PROBE,
        preset=Preset(
            why="Debug and status pages show settings, versions, environment variables or "
            "internal state, and sometimes let you change them.",
            steps=(
                "Turn the debug tools off in production, or put them behind a login.",
                "Re-check this issue afterwards.",
            ),
        ),
        owasp=("A02",),
        cwe=(489,),
    ),
    Code(
        "SF-EXP-206",
        "Stack traces in error answers",
        ("re.verbose_errors",),
        passed="Errors don't show stack traces",
        sources=PROBE,
        preset=Preset(
            why="Stack traces show your frameworks, file paths and sometimes queries: a guide "
            "to what to attack next.",
            steps=(
                "Turn off debug mode in production.",
                "Return a short error message and log the details on the server.",
            ),
            examples=(
                Snippet(
                    "Django (settings.py)",
                    "DEBUG = False",
                ),
                Snippet(
                    "PHP (php.ini)",
                    "display_errors = Off\nlog_errors = On",
                ),
            ),
        ),
        owasp=("A02", "A10"),
        cwe=(209,),
    ),
    Code(
        "SF-EXP-207",
        "API answers with more data than the page shows",
        ("re.overexposed_response",),
        passed="API answers hold only what pages show",
        sources=PROBE,
        preset=Preset(
            why="The browser gets every field the API sends, even if the page hides it. Extra "
            "fields like emails, roles or internal ids are readable by anyone.",
            steps=(
                "Return only the fields the page needs: map database rows to a small response "
                "object.",
                "Check the endpoints in the evidence for other users' data.",
            ),
        ),
        owasp=("A01",),
    ),
    Code(
        "SF-EXP-208",
        "API calls aren't rate limited",
        ("re.api_no_rate_limit",),
        passed="API calls are rate limited",
        sources=PROBE,
        preset=Preset(
            why="Without a limit, one script can call the API as fast as it likes: to scrape "
            "data, guess codes or run up your costs.",
            steps=(
                "Add a per-IP or per-user rate limit in front of the API (your host's firewall, "
                "the reverse proxy, or a middleware in the app).",
            ),
            examples=(
                Snippet(
                    "nginx",
                    "# in the http block\n"
                    "limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;\n"
                    "\n"
                    "location /api/ {\n"
                    "  limit_req zone=api burst=20 nodelay;\n"
                    "  limit_req_status 429;\n"
                    "}",
                ),
            ),
            refs=(
                (
                    "nginx: limit_req",
                    "https://nginx.org/en/docs/http/ngx_http_limit_req_module.html",
                ),
            ),
        ),
        owasp=("A06",),
        cwe=(799,),
    ),
    Code(
        "SF-EXP-209",
        "WebMCP tools declared",
        ("re.webmcp_declared",),
        passed="No WebMCP tools declared",
        sources=STATIC,
        preset=Preset(
            why="The page offers tools to AI agents through WebMCP. An agent on the page sees "
            "each tool and can call it with the visitor's login, so tools that change data are "
            "as sensitive as your API.",
            steps=(
                "Check the tool list in the evidence and remove tools you didn't mean to publish.",
                "Tools that create, change, delete or pay must check login and permissions on "
                "the server, and ask the user to confirm.",
                "Treat text a tool returns from user content as untrusted (prompt injection).",
            ),
            false_alarm="Read-only tools on public data (search, product details) are what "
            "WebMCP is for.",
            refs=(("WebMCP draft", "https://webmachinelearning.github.io/webmcp/"),),
        ),
    ),
    Code(
        "SF-EXP-210",
        "Server status page readable",
        ("exposed.server_status",),
        passed="No server status page",
        sources=FILES,
        owasp=("A02",),
        preset=Preset(
            why="Apache's status page is public. It shows server load and uptime and, with "
            "ExtendedStatus on (the default), visitors' addresses and the URLs being requested "
            "right now, including tokens in query strings.",
            steps=(
                "Allow /server-status only from the server itself or your own IP, or unload "
                "mod_status.",
            ),
            snippet=Snippet(
                "Apache",
                '<Location "/server-status">\n'
                "    SetHandler server-status\n"
                "    Require local\n"
                "</Location>",
            ),
            refs=(("Apache: mod_status", "https://httpd.apache.org/docs/2.4/mod/mod_status.html"),),
        ),
    ),
    Code(
        "SF-EXP-211",
        "PHP info page readable",
        ("exposed.phpinfo_php",),
        passed="No phpinfo page",
        sources=FILES,
        owasp=("A02",),
        preset=Preset(
            why="A phpinfo() page shows your PHP version, modules, file paths and settings, and "
            "often environment variables with database passwords or API keys.",
            steps=(
                "Delete phpinfo.php (and copies like info.php) from the server.",
                "If it showed passwords or keys, rotate them.",
            ),
            refs=(("PHP: phpinfo", "https://www.php.net/manual/en/function.phpinfo.php"),),
        ),
    ),
    Code(
        "SF-EXP-212",
        "Firebase database address in scripts",
        ("re.firebase_database",),
        preset=Preset(
            why="The page names your Firebase Realtime Database. That is normal, but if its "
            "rules allow public reads, anyone can download the whole database. SecFlash doesn't "
            "test it, because that request goes to Google, not to your site.",
            steps=(
                'Open https://<database>/.json?shallow=true in a private window: "Permission '
                'denied" is what you want to see.',
                "In the Firebase console, Realtime Database, Rules: make reads and writes need "
                "sign-in, ideally per user.",
            ),
            snippet=Snippet(
                "Firebase rules",
                "{\n"
                '  "rules": {\n'
                '    "users": {\n'
                '      "$uid": {\n'
                '        ".read": "$uid === auth.uid",\n'
                '        ".write": "$uid === auth.uid"\n'
                "      }\n"
                "    }\n"
                "  }\n"
                "}",
            ),
            false_alarm='If the database answers "Permission denied", there is nothing to '
            "fix: the address alone isn't a secret.",
            refs=(
                (
                    "Firebase: Realtime Database rules",
                    "https://firebase.google.com/docs/database/security",
                ),
            ),
        ),
    ),
    Code(
        "SF-EXP-213",
        "Supabase tables readable without login",
        ("re.supabase_readable",),
        attack=("T1213.006",),
        passed="No Supabase tables readable without login",
        sources=PROBE,
        preset=Preset(
            why="The Supabase anon key ships in the browser, so anyone can call your REST API "
            "with it. If a table answers a read with no login, Row Level Security is off or too "
            "open and anyone can download its rows.",
            steps=(
                "Turn on Row Level Security for every table in the evidence, in the Supabase "
                "dashboard (Authentication > Policies) or with ALTER TABLE ... ENABLE ROW LEVEL "
                "SECURITY.",
                "Write a policy per table so only the right rows are returned for the logged-in "
                "user; a table with no policy and RLS on returns nothing.",
                "Keep the service_role key on the server only; never ship it to the browser.",
                "Re-check this issue afterwards.",
            ),
            snippet=Snippet(
                "SQL (Supabase)",
                "alter table public.profiles enable row level security;\n"
                'create policy "own rows" on public.profiles\n'
                "  for select using (auth.uid() = user_id);",
            ),
        ),
        owasp=("A01",),
        cwe=(862,),
    ),
    Code(
        "SF-EXP-214",
        "Public storage buckets",
        ("re.public_buckets",),
        attack=("T1530",),
        passed="No public storage buckets",
        sources=PROBE,
        preset=Preset(
            why="A storage bucket reachable without login serves its files to anyone with the "
            "link, and a listable one lets anyone read the name of every file in it. Private user "
            "uploads (IDs, invoices, photos) leak this way.",
            steps=(
                "Make the bucket private and serve files through short-lived signed URLs, or add "
                "access rules so only the owner can read their files.",
                "For Supabase Storage, turn the bucket's Public toggle off and add storage "
                "policies; for S3/GCS, remove public-read and any anonymous List permission; for "
                "Firebase Storage, tighten the storage security rules.",
                "Re-check this issue afterwards.",
            ),
        ),
        owasp=("A01",),
        cwe=(732,),
    ),
]
