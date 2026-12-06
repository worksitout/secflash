"""SF-EXP codes for leftovers in pages (400), with our preset text.
Uses: core.codes.exposure (the source tuples), exposure_keys (_DUMP), core.codes.model.
Used by: core.codes.
"""

from core.codes.exposure import FILES, STATIC, VISIT
from core.codes.exposure_keys import _DUMP
from core.codes.model import Code, Preset, Snippet

EXPOSURE_PAGES: list[Code] = [
    # 400 Leftovers in pages
    Code(
        "SF-EXP-401",
        "HTML comments with internal notes",
        ("re.html_comments",),
        passed="No HTML comments with internal notes",
        sources=VISIT,
        preset=Preset(
            why="HTML comments are sent to every visitor. Notes about internals, old features or "
            "credentials help an attacker more than they help you.",
            steps=(
                "Strip comments from production HTML (most template engines and minifiers "
                "can), and remove notes from the templates.",
            ),
        ),
        owasp=("A01",),
        cwe=(615,),
    ),
    Code(
        "SF-EXP-402",
        "Developer comments left in shipped scripts",
        ("re.comments_left",),
        passed="No developer comments in scripts",
        sources=STATIC,
        preset=Preset(
            why="Comments and console logging in shipped scripts explain what the code does "
            "and why, which saves an attacker reading time.",
            steps=("Strip comments, console.log and debugger statements in production builds.",),
            snippet=Snippet(
                "vite.config.ts",
                "export default { esbuild: { drop: ['console', 'debugger'], "
                "legalComments: 'none' } }",
            ),
            examples=(
                Snippet(
                    "next.config.js",
                    "module.exports = { compiler: { removeConsole: true } }",
                ),
            ),
        ),
        owasp=("A01",),
        cwe=(615,),
    ),
    Code(
        "SF-EXP-403",
        "Generator version tag",
        ("re.generator_version",),
        passed="No generator version tags",
        sources=VISIT,
        owasp=("A02",),
        preset=Preset(
            why="A generator meta tag names your platform and exact version (e.g. WordPress "
            "6.4.2). Attackers match versions to known holes, and bots scan for them.",
            steps=(
                "Keep the platform, theme and plugins updated: that is the real fix.",
                "Remove the version from the page head.",
            ),
            examples=(
                Snippet(
                    "WordPress (functions.php)",
                    "remove_action('wp_head', 'wp_generator');",
                ),
            ),
            false_alarm="On a fully updated platform this is low risk; removing the tag is "
            "tidying up, updating is what matters.",
            refs=(
                (
                    "WordPress: wp_generator",
                    "https://developer.wordpress.org/reference/functions/wp_generator/",
                ),
            ),
        ),
    ),
    Code(
        "SF-EXP-404",
        "Revealing tags in the page head",
        ("re.head_leaks",),
        sources=VISIT,
        owasp=("A01",),
        preset=Preset(
            why="Tags in the page head name things you didn't mean to publish: a staging or "
            "internal host in canonical, og:url or preconnect links, an internal CSP report "
            "address, or a meta tag saying the site runs in development mode.",
            steps=(
                "Build the live site with production settings so these tags point at the live "
                "host.",
                "Remove environment and build meta tags from the template.",
            ),
            false_alarm="A staging copy that is meant to be public names itself; check the host "
            "in the evidence is the one you expect.",
        ),
    ),
    Code(
        "SF-EXP-405",
        "Debug state in the page",
        ("re.dom_debug_state",),
        sources=VISIT,
        owasp=("A02",),
        cwe=(489,),
        preset=Preset(
            why="The data the page was built from says debug mode is on, the app runs in a "
            "development or staging environment, or lists feature flags named like unreleased "
            "or internal features. It tells people which switches to try.",
            steps=(
                "Build and run production with production settings (NODE_ENV=production, debug "
                "off).",
                "Work out feature flags on the server and send the browser only the ones it needs.",
            ),
            false_alarm="Flags for features that are already public are harmless; check the "
            "names in the evidence.",
        ),
    ),
    Code(
        "SF-EXP-406",
        "Extra data in the page's initial state",
        ("re.dom_state_data",),
        passed="Initial page state holds only what the page shows",
        sources=VISIT,
        owasp=("A01",),
        preset=Preset(
            why="Frameworks put the data a page was built from into the HTML (Next.js page "
            "data, Nuxt's payload, a store's initial state). This page sends logged-out "
            "visitors more than it shows, readable with View source.",
            steps=(
                "Pass only the fields the page shows: map database rows to a small object "
                "before they reach the page or a client component.",
                "Keep secrets in server-only settings and rotate any that were exposed.",
            ),
            examples=(
                Snippet(
                    "Next.js",
                    "// not <Profile user={row} />: that sends every column\n"
                    "const row = await db.user.findUnique({ where: { slug } })\n"
                    "return <Profile user={{ name: row.name, avatar: row.avatarUrl }} />",
                ),
                Snippet(
                    "Nuxt",
                    "const { data } = await useFetch('/api/user', { pick: ['name', 'avatar'] })",
                ),
            ),
            refs=(("Next.js: Data security", "https://nextjs.org/docs/app/guides/data-security"),),
        ),
    ),
    Code(
        "SF-EXP-407",
        "Client view state",
        ("re.client_view_state",),
        sources=VISIT,
        owasp=("A08",),
        preset=Preset(
            why="JSF or ASP.NET keeps the page's state in a hidden field on the client. If it "
            "isn't encrypted and signed, anyone can read it, and a crafted JSF view state can "
            "run code on the server (insecure deserialization).",
            steps=(
                "JSF: keep view state on the server, or turn on encryption and signing in your "
                "JSF implementation (MyFaces or Mojarra).",
                "ASP.NET: keep the ViewState MAC on, set ViewStateEncryptionMode to Always, and "
                "use a machine key that isn't shared or published.",
            ),
            examples=(
                Snippet(
                    "web.xml (JSF)",
                    "<context-param>\n"
                    "  <param-name>jakarta.faces.STATE_SAVING_METHOD</param-name>\n"
                    "  <param-value>server</param-value>\n"
                    "</context-param>\n"
                    "<!-- older javax.faces apps: javax.faces.STATE_SAVING_METHOD -->",
                ),
                Snippet(
                    "web.config (ASP.NET)",
                    '<pages enableViewStateMac="true" viewStateEncryptionMode="Always" />',
                ),
            ),
            false_alarm="A MAC-protected ASP.NET ViewState can't be tampered with; then the "
            "only question is whether the readable data in it is private.",
        ),
    ),
    Code(
        "SF-EXP-408",
        "Hidden admin controls in the page",
        ("re.dom_hidden_admin",),
        sources=VISIT,
        owasp=("A06",),
        cwe=(602,),
        preset=Preset(
            why="The page holds links or buttons to admin or debug areas, hidden with CSS. "
            "Hiding stops nobody: they are in the HTML for anyone to read and open.",
            steps=(
                "Render admin links on the server, only for signed-in admins.",
                "Make sure the admin pages and their APIs check the user's role on the server.",
            ),
            false_alarm="If the admin pages already demand an admin login, this only reveals "
            "that they exist.",
            refs=(
                (
                    "CWE-602: Client-side enforcement",
                    "https://cwe.mitre.org/data/definitions/602.html",
                ),
            ),
        ),
    ),
    Code(
        "SF-EXP-409",
        "Values the browser could change",
        ("re.dom_client_values",),
        sources=VISIT,
        owasp=("A06",),
        cwe=(472,),
        preset=Preset(
            why="Hidden form fields or data attributes hold prices, roles, user or owner ids "
            "that go back to the server. Anyone can edit them before sending.",
            steps=(
                "Have the server look up prices, roles and owners itself from the item or "
                "session, and ignore such values from the browser.",
                "Then remove the hidden fields.",
            ),
            false_alarm="This is a heuristic: fine if the server already ignores these values, "
            "so check how the form is handled.",
            refs=(
                (
                    "CWE-472: Assumed-immutable parameter",
                    "https://cwe.mitre.org/data/definitions/472.html",
                ),
            ),
        ),
    ),
    Code(
        "SF-EXP-410",
        "Suspicious links",
        ("re.suspicious_links",),
        owasp=("A01",),
        preset=Preset(
            why="The page links to places that may be private: admin tools, staging copies, API "
            "docs or shared documents. Nothing was proven; these are leads to check.",
            steps=(
                "Open each link logged out, in a private window.",
                "Put admin tools, staging and API docs behind a login or an IP allow-list.",
                "Remove links to shared documents that shouldn't be public, and turn off "
                "'anyone with the link' sharing on them.",
            ),
            false_alarm="Links to public docs or a public demo are fine: ignore them with a "
            "reason.",
        ),
    ),
    Code(
        "SF-EXP-411",
        "Backups, dumps, logs or settings files",
        ("re.exposed_files",),
        passed="No backup or log files linked",
        preset=_DUMP,
        owasp=("A01",),
    ),
    Code(
        "SF-EXP-412",
        "Backup archive readable",
        ("exposed.backup_zip",),
        passed="No backup archives on the site",
        sources=FILES,
        preset=_DUMP,
        owasp=("A01",),
        cwe=(530,),
    ),
    Code(
        "SF-EXP-413",
        "Database dump readable",
        ("exposed.backup_sql", "exposed.dump_sql"),
        passed="No database dumps on the site",
        sources=FILES,
        preset=_DUMP,
        owasp=("A01",),
        cwe=(530,),
    ),
    Code(
        "SF-EXP-414",
        "Folder listing file (.DS_Store)",
        ("exposed.DS_Store",),
        sources=FILES,
        owasp=("A01",),
        preset=Preset(
            why="macOS leaves .DS_Store files in folders. One on your site lists the names of "
            "the files and subfolders next to it, which can point at backups or private files.",
            steps=(
                "Delete .DS_Store files from the deployed site and add .DS_Store to .gitignore.",
                "Block dotfiles at the web server (keep /.well-known reachable).",
            ),
            snippet=Snippet(
                "nginx",
                "location ~ /\\.(?!well-known/) { deny all; return 404; }",
            ),
        ),
    ),
    Code("SF-EXP-499", "Other leftover", ("exposed.",), catch_all=True),
]
