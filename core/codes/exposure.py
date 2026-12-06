"""SF-EXP codes: what someone reading your public files learns. Source and bundles (100) here, with
the source tuples the other tables share; routes and endpoints (200, exposure_routes), keys and
tokens (300, exposure_keys), leftovers in pages (400, exposure_pages). All with our preset text.
Uses: core.codes.model. Used by: core.codes, exposure_routes, exposure_keys, exposure_pages.
"""

from core.codes.model import Code, Preset, Snippet

STATIC = ("re_static",)
PROBE = ("re_probe",)
VISIT = ("page_visit",)  # the DOM findings come from the page visit
FILES = ("exposed",)

_GIT = Preset(
    why="Your git repository can be downloaded from the site. With it anyone gets the full "
    "source code and its history, including passwords and keys that were ever committed.",
    steps=(
        "Block every path starting with /.git at the web server, or deploy without the .git "
        "folder (build artefacts only).",
        "Treat every secret ever committed to the repo as leaked: rotate them.",
    ),
    snippet=Snippet("nginx", "location ~ /\\.(git|svn) { deny all; return 404; }"),
    examples=(
        Snippet("Caddyfile", "@vcs path /.git/* /.svn/*\nrespond @vcs 404"),
        Snippet("Apache (.htaccess)", "RedirectMatch 404 /\\.(git|svn)(/|$)"),
    ),
)

_SVN = Preset(
    why="Your Subversion working copy can be downloaded from the site. With it anyone gets the "
    "source code, and often passwords and keys that were ever committed.",
    steps=(
        "Block every path starting with /.svn at the web server, or deploy without the .svn "
        "folder (build artefacts only).",
        "Treat every secret ever committed to the repo as leaked: rotate them.",
    ),
    snippet=_GIT.snippet,
    examples=_GIT.examples,
)

EXPOSURE: list[Code] = [
    # 100 Source and bundles
    Code(
        "SF-EXP-101",
        "Public source maps",
        ("re.source_map_public",),
        passed="No public source maps",
        sources=STATIC,
        preset=Preset(
            why="Source maps rebuild your original source code, with comments and file names, "
            "from the minified bundle. Anyone can read how the app works and what it calls.",
            steps=(
                "Turn source maps off for production builds, or build them 'hidden' and keep "
                "the .map files off the web server.",
                "For error tracking, upload the maps to your error tracker privately.",
                "Block *.map at the web server as a safety net.",
            ),
            snippet=Snippet("vite.config.ts", "export default { build: { sourcemap: false } }"),
            examples=(
                Snippet(
                    "next.config.js",
                    "// off by default; make sure this isn't set to true\n"
                    "module.exports = { productionBrowserSourceMaps: false }",
                ),
                Snippet(
                    "webpack.config.js",
                    "// no maps, or 'hidden-source-map' and keep the .map files off the server\n"
                    "module.exports = { devtool: false }",
                ),
                Snippet(
                    "nginx",
                    "location ~* \\.map$ { deny all; return 404; }",
                ),
            ),
            refs=(
                ("Vite: build.sourcemap", "https://vite.dev/config/build-options"),
                ("webpack: devtool", "https://webpack.js.org/configuration/devtool/"),
            ),
        ),
        owasp=("A01",),
        cwe=(540,),
    ),
    Code(
        "SF-EXP-102",
        "Readable, unminified bundles",
        ("re.bundle_readable",),
        passed="Bundles minified",
        sources=STATIC,
        preset=Preset(
            why="Unminified code keeps its names and structure, so reading your app's logic "
            "takes minutes instead of days.",
            steps=(
                "Build with your tool's production mode (it minifies by default).",
                "Deploy the build output folder, not the source.",
            ),
        ),
    ),
    Code(
        "SF-EXP-103",
        "Development build in production",
        ("re.dev_build",),
        passed="Production build",
        sources=STATIC,
        preset=Preset(
            why="Development builds are slower, show detailed errors and often include debug "
            "helpers that make the app easier to probe.",
            steps=(
                "Deploy the output of the production build (NODE_ENV=production), never the "
                "development server.",
            ),
        ),
        owasp=("A02",),
        cwe=(489,),
    ),
    Code(
        "SF-EXP-104",
        "Git repository readable",
        ("exposed.git_HEAD",),
        passed="No .git folder on the site",
        sources=FILES,
        preset=_GIT,
        owasp=("A01",),
        cwe=(527,),
    ),
    Code(
        "SF-EXP-105",
        "Git config readable",
        ("exposed.git_config",),
        sources=FILES,
        preset=_GIT,
        owasp=("A01",),
        cwe=(527,),
    ),
    Code(
        "SF-EXP-106",
        "Subversion folder readable",
        ("exposed.svn_entries",),
        passed="No .svn folder on the site",
        sources=FILES,
        preset=_SVN,
        owasp=("A01",),
        cwe=(527,),
    ),
    Code(
        "SF-EXP-107",
        "Signing or secret logic in the browser",
        ("re.client_side_signing",),
        passed="No signing done in the browser",
        sources=STATIC,
        owasp=("A06",),
        cwe=(602,),
        preset=Preset(
            why="Browser code that signs requests (HMAC) or holds a signing secret gives that "
            "secret to every visitor. Anyone can then sign their own requests, or change a "
            "price before it is signed.",
            steps=(
                "Check the matches in the evidence: a hash of public data is fine, a secret key "
                "is not.",
                "Move signing and price or permission calculations to the server.",
                "If a real secret was in the code, rotate it.",
            ),
            false_alarm="Signing with a key made in the visitor's own browser (end-to-end "
            "encryption, device keys) is fine: that isn't a shared secret.",
            refs=(
                (
                    "CWE-602: Client-side enforcement",
                    "https://cwe.mitre.org/data/definitions/602.html",
                ),
            ),
        ),
    ),
]
