"""Fix texts for RE exposure findings, written for the app's build tool, and the copy-ready fix
prompt each finding carries. All wording lives here so it is reviewed in one place.

Uses: core.findings. Used by: worker.jobs.re_exposure.static, .probe.
"""

from core.findings import FindingIn

# check_id -> {framework or "*": fix}. "*" is the fallback for any build tool.
FIXES: dict[str, dict[str, str]] = {
    "re.source_map_public": {
        "vite": "In vite.config: build: { sourcemap: false }. For error tracking use "
        "sourcemap: 'hidden' and upload the maps to Sentry privately, then delete them from the "
        "deploy folder.",
        "next": "In next.config.js remove productionBrowserSourceMaps: true (false is the "
        "default). For error tracking upload maps with Sentry's plugin and set "
        "hideSourceMaps: true.",
        "cra": "Build with GENERATE_SOURCEMAP=false (in .env.production or the build command).",
        "webpack": "In the production webpack config set devtool: false (or 'hidden-source-map' "
        "and keep the .map files off the server).",
        "nuxt": "In nuxt.config set sourcemap: { client: false }.",
        "sveltekit": "In vite.config set build: { sourcemap: false }.",
        "angular": 'In angular.json, production configuration: "sourceMap": false.',
        "*": "Stop publishing .map files: turn source maps off for production builds, or build "
        "them 'hidden' and keep them off the web server. Then block *.map at the web server.",
    },
    "re.bundle_readable": {
        "vite": "Vite minifies by default: check build.minify isn't false and that you deploy "
        "the dist/ folder, not the source.",
        "next": "Next minifies production builds: deploy the output of next build, not next dev.",
        "webpack": "Build with mode: 'production' so Terser minifies the bundle.",
        "*": "Minify production JavaScript (esbuild, Terser or your build tool's production "
        "mode). Optional extra: javascript-obfuscator on the one or two files with sensitive "
        "client logic. It makes bundles bigger and slower, and only slows an attacker down.",
    },
    "re.comments_left": {
        "vite": "In vite.config: esbuild: { drop: ['console', 'debugger'], legalComments: "
        "'none' }.",
        "next": "In next.config.js: compiler: { removeConsole: true }.",
        "webpack": "TerserPlugin options: compress: { drop_console: true, drop_debugger: true }, "
        "format: { comments: false }.",
        "*": "Strip comments, console.log and debugger statements in production builds "
        "(Terser: drop_console, comments: false; esbuild: drop: ['console','debugger']).",
    },
    "re.internal_urls": {
        "*": "Take internal and staging addresses out of the production bundle: read the API "
        "base URL from a build-time environment variable per environment, and never ship "
        "admin or internal hosts to the browser.",
    },
    "re.hidden_routes": {
        "*": "Check every API behind these pages enforces login and roles on the server (that "
        "is the real fix). Then move admin pages into their own app, or lazy-load them only "
        "after a server-side role check, so their routes aren't in the public bundle.",
    },
    "re.dev_build": {
        "vite": "Deploy the output of vite build, never the dev server (vite or npm run dev).",
        "next": "Run next build and next start in production, never next dev.",
        "*": "Deploy a production build (NODE_ENV=production), never the development server.",
    },
    "re.client_side_signing": {
        "*": "Move the signing or calculation to the server. A secret in the browser is not a "
        "secret: anyone can read it and sign their own requests. Issue short-lived tokens per "
        "session instead.",
    },
    "re.webmcp_declared": {
        "*": "Only declare read-only tools publicly. Tools that create, change or delete data "
        "must check the user's login and permissions on the server, like any other API call.",
    },
    "re.dom_state_data": {
        "next": "Return only what the page renders from getServerSideProps / getStaticProps (or "
        "pass only those fields from a server component to client components). Map database rows "
        "to a small object first; never pass a whole user, order or config object.",
        "nuxt": "Return only the fields the page shows from useAsyncData / useFetch (use pick: "
        "[...] or transform) and keep secrets in runtimeConfig, not runtimeConfig.public.",
        "*": "The page's initial state is sent as HTML to every visitor. Build it from only the "
        "fields this page shows, never other users' emails, role flags or secrets. Keep secrets "
        "on the server and rotate any that were exposed.",
    },
    "re.dom_tokens": {
        "*": "Don't write tokens into the HTML of public pages. Issue them after login, in an "
        "HttpOnly cookie, and rotate the one that was exposed. A Supabase service_role key "
        "belongs on the server only: rotate it in the Supabase dashboard (Settings, API) and use "
        "the anon key with Row Level Security in the browser.",
    },
    "re.dom_secret_key": {
        "next": "Revoke the key and issue a new one. Keep it in a server-only env var (no "
        "NEXT_PUBLIC_ prefix) and use it only in server code or route handlers.",
        "vite": "Revoke the key and issue a new one. Only VITE_-prefixed vars reach the browser: "
        "keep secrets unprefixed and call the service from your server.",
        "nuxt": "Revoke the key and issue a new one. Keep it in runtimeConfig, not "
        "runtimeConfig.public.",
        "*": "Revoke the key now and issue a new one, then keep it on the server only. Remove it "
        "from templates, comments, data attributes and the page's state.",
    },
    "re.dom_debug_state": {
        "*": "Build production with production settings (NODE_ENV=production, debug off) and "
        "send the browser only the feature flags it needs, evaluated on the server: not the "
        "whole list with unreleased or internal names.",
    },
    "re.client_view_state": {
        "*": "JSF: keep view state on the server (javax.faces.STATE_SAVING_METHOD=server) or "
        "encrypt and sign it (MyFaces: org.apache.myfaces.USE_ENCRYPTION; Mojarra: "
        "ClientSideSecretKey). ASP.NET: keep ViewStateMac on and set ViewStateEncryptionMode="
        '"Always" with a machine key that isn\'t shared or published.',
    },
    "re.exposed_files": {
        "*": "Delete the files from the web root (and from any backup or export folder the web "
        "server serves), then rotate every password or key they held. Remove the links from "
        "the page. Revoke signed storage links and shut down developer tunnels.",
    },
    "re.suspicious_links": {
        "*": "Open each link logged out. Put admin tools, staging copies and API docs behind a "
        "login or an IP allow-list, and remove links to shared documents that shouldn't be public.",
    },
    "re.firebase_database": {
        "*": "In the Firebase console, open Realtime Database, Rules, and make sure reads and "
        'writes need sign-in (".read": "auth != null" at least, better per-user rules).',
    },
    "re.head_leaks": {
        "*": "Build the production site with production settings so canonical, og:url, "
        "preconnect and CSP report addresses point at the live host, and drop environment or "
        "build meta tags from the template.",
    },
    "re.dom_public_keys": {
        "*": "Nothing to remove: these keys are meant to be public. Check the setting each one "
        "depends on: Firebase and Supabase security rules (Row Level Security on every table), "
        "and referrer or API restrictions on Google and Mapbox keys.",
    },
    "re.dom_client_values": {
        "*": "Make the server look up prices, roles and owners itself from the item or session "
        "ID, and ignore any such value sent by the browser. Then remove the hidden fields.",
    },
    "re.html_comments": {
        "*": "Strip HTML comments from production templates (most template engines have a "
        "server-side comment syntax that never reaches the browser, e.g. {# #} in Jinja, "
        "{{!-- --}} in Handlebars) and remove credentials or internal addresses from them.",
    },
    "re.dom_hidden_admin": {
        "*": "Render admin links only for signed-in admins, on the server, instead of hiding "
        "them with CSS. And make sure the admin pages themselves check the user's role.",
    },
    "re.generator_version": {
        "*": "Remove the generator meta tag or its version number (WordPress: "
        "remove_action('wp_head', 'wp_generator')), and keep the platform updated.",
    },
    "re.graphql_introspection": {
        "*": "Turn off introspection in production. Apollo Server: introspection: false. "
        "graphql-yoga: useDisableIntrospection(). Hasura: disable it for public roles. Also "
        "check that every resolver enforces auth: hiding the schema isn't access control.",
    },
    "re.openapi_public": {
        "*": "Put API docs behind login, or turn them off in production. FastAPI: "
        "FastAPI(docs_url=None, redoc_url=None, openapi_url=None). Spring: "
        "springdoc.api-docs.enabled=false. Express: mount swagger-ui only in development.",
    },
    "re.debug_endpoints": {
        "*": "Turn debug pages off in production. Spring Boot: "
        "management.endpoints.web.exposure.include=health. Django: DEBUG = False. Laravel: "
        "APP_DEBUG=false and no Telescope in production. Go: don't import net/http/pprof or "
        "expvar on the public listener.",
    },
    "re.verbose_errors": {
        "*": "Show a plain error page to visitors and log the details on the server. Express: "
        "NODE_ENV=production and your own error handler. Django: DEBUG = False. Flask: "
        "debug=False. PHP: display_errors = Off.",
    },
    "re.overexposed_response": {
        "*": "Return only the fields the page shows. Use a response schema or serializer per "
        "endpoint (pydantic response_model, DTOs, Rails serializers) and never send password "
        "hashes, tokens or role flags the client doesn't need.",
    },
    "re.api_no_rate_limit": {
        "*": "Add a rate limit per IP and per account: Cloudflare rate limiting rules, Caddy's "
        "rate_limit module, nginx limit_req, or in the app (slowapi, express-rate-limit). "
        "Answer 429 with Retry-After when it trips.",
    },
    "re.supabase_readable": {
        "*": "Turn on Row Level Security for every table (Supabase dashboard, Authentication > "
        "Policies, or ALTER TABLE ... ENABLE ROW LEVEL SECURITY) and write a policy per table so "
        "each user only reads their own rows. The anon key is safe in the browser only with RLS "
        "on. Keep the service_role key on the server; never ship it. Re-check afterwards.",
    },
    "re.public_buckets": {
        "*": "Make each bucket private and serve files through short-lived signed URLs. Supabase "
        "Storage: turn the bucket's Public toggle off and add storage policies. S3/GCS: remove "
        "public-read and any anonymous List permission. Firebase Storage: tighten the storage "
        "security rules so reads need auth.",
    },
}


def fix_for(check_id: str, framework: str) -> str:
    texts = FIXES.get(check_id, {})
    return texts.get(framework) or texts.get("*", "")


def prompt_for(f: FindingIn, framework: str) -> str:
    """A prompt the user pastes into their coding assistant to fix this one finding."""
    # A merged per-app finding lists its scripts in "files" (other checks keep dicts there).
    files = [x for x in f.evidence.get("files") or [] if isinstance(x, str)]
    where = f.evidence.get("file") or (", ".join(files[:5]) if files else f.location)
    total = int(f.evidence.get("file_count") or len(files))
    if files and not f.evidence.get("file") and total > 5:
        where += f" and {total - 5} more"
    tool = "" if framework == "plain" else f" The app is built with {framework}."
    return (
        f"SecFlash (RE exposure check) found: {f.title}. Where: {where}.{tool}\n"
        f"Why it matters: {f.summary}\n"
        f"Fix: {f.fix}\n"
        "Make this change in the codebase, keep the app's behaviour the same, and tell me what "
        "you changed and how I can confirm it's fixed."
    )


def finish(f: FindingIn, framework: str) -> FindingIn:
    """Fill in the build-tool-specific fix and the fix prompt."""
    f.fix = f.fix or fix_for(f.check_id, framework)
    f.evidence = {**f.evidence, "framework": framework, "fix_prompt": prompt_for(f, framework)}
    return f
