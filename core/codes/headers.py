"""SF-SEC-1xx: security headers, with our preset text and the same fix written for each common
stack. Part of the Security group; core.codes.security puts these first in its list.
Uses: core.codes.model, core.codes.stack_examples. Used by: core.codes.security.
"""

from core.codes.model import Code, Preset, Snippet
from core.codes.stack_examples import MDN_HEADERS, header_examples, mdn_header, owasp_cs, rfc

H = ("headers",)

HEADERS: list[Code] = [
    # 100 Security headers
    Code(
        "SF-SEC-101",
        "HSTS header missing",
        ("headers.hsts_missing",),
        passed="Strict-Transport-Security set",
        sources=H,
        preset=Preset(
            why="Without HSTS a visitor's first request can go over plain http, where anyone on "
            "the same network can read or change it before your redirect to https kicks in.",
            steps=(
                "Send Strict-Transport-Security on every https response.",
                "Start with a short max-age, check nothing breaks, then raise it to one year.",
                "Add includeSubDomains only when every subdomain serves https.",
            ),
            snippet=Snippet(
                "nginx",
                'add_header Strict-Transport-Security "max-age=31536000; '
                'includeSubDomains" always;',
            ),
            examples=header_examples(
                "Strict-Transport-Security",
                "max-age=31536000; includeSubDomains",
                "app.use(helmet({ strictTransportSecurity: { maxAge: 31536000 } }))",
            ),
            refs=(
                mdn_header("Strict-Transport-Security"),
                owasp_cs("HTTP_Strict_Transport_Security"),
                rfc(6797, "HTTP Strict Transport Security"),
            ),
        ),
        owasp=("A04",),
        cwe=(319,),
    ),
    Code(
        "SF-SEC-102",
        "HSTS max-age too short",
        ("headers.hsts_short",),
        passed="HSTS lasts long enough",
        sources=H,
        preset=Preset(
            why="A short max-age means browsers forget the https-only rule quickly, so the "
            "protection keeps lapsing for returning visitors.",
            steps=("Raise max-age to at least 15552000 (180 days); one year (31536000) is usual.",),
            snippet=Snippet("HTTP header", "Strict-Transport-Security: max-age=31536000"),
            refs=(
                mdn_header("Strict-Transport-Security"),
                rfc(6797, "HTTP Strict Transport Security"),
            ),
        ),
        owasp=("A04",),
    ),
    Code(
        "SF-SEC-103",
        "Content security policy missing",
        ("headers.csp_missing",),
        passed="Content security policy set",
        sources=H,
        preset=Preset(
            why="A content security policy tells the browser which scripts may run. Without one, "
            "a single injected script tag runs with full access to the page and its visitors.",
            steps=(
                "List the script, style and image hosts the site really uses.",
                "Send a Content-Security-Policy header that allows only those, starting with "
                "default-src 'self'.",
                "Try it first as Content-Security-Policy-Report-Only and watch the browser "
                "console, then switch to the enforcing header.",
            ),
            snippet=Snippet(
                "HTTP header",
                "Content-Security-Policy: default-src 'self'; img-src 'self' data:; "
                "object-src 'none'; frame-ancestors 'none'",
            ),
            examples=header_examples(
                "Content-Security-Policy",
                "default-src 'self'; img-src 'self' data:; object-src 'none'; "
                "frame-ancestors 'none'",
                "// helmet's defaults include default-src 'self' and object-src 'none'\n"
                "app.use(helmet({\n  contentSecurityPolicy: {\n"
                '    directives: { imgSrc: ["\'self\'", "data:"], frameAncestors: ["\'none\'"] },\n'
                "  },\n}))",
            ),
            false_alarm="An API that only answers JSON gains little from a CSP; it matters on HTML "
            "pages.",
            refs=(mdn_header("Content-Security-Policy"), owasp_cs("Content_Security_Policy")),
        ),
        owasp=("A02",),
        cwe=(693,),
    ),
    Code(
        "SF-SEC-104",
        "Content security policy lets untrusted scripts run",
        ("headers.csp_unsafe_inline",),
        passed="Content security policy blocks inline and unknown scripts",
        sources=H,
        preset=Preset(
            why="A CSP exists to stop injected scripts. With 'unsafe-inline' or a wildcard in "
            "script-src, an attacker who gets one line of HTML onto a page can run their own "
            "script, and the browser will allow it.",
            steps=(
                "List the script hosts you really use (analytics, payments and so on).",
                "Replace * and 'unsafe-inline' in script-src with exactly those hosts; give "
                "inline scripts a nonce or a hash instead.",
                "Deploy, then re-check this issue. The browser console shows anything the new "
                "policy blocks.",
            ),
            snippet=Snippet(
                "HTTP header",
                "Content-Security-Policy: default-src 'self'; script-src 'self' "
                "'nonce-{random per response}' https://your-analytics.example",
            ),
            false_alarm="Browsers ignore 'unsafe-inline' when script-src also has a nonce or a "
            "hash, so a policy with both is safer than it looks.",
            refs=(mdn_header("Content-Security-Policy"), owasp_cs("Content_Security_Policy")),
        ),
        owasp=("A02",),
        cwe=(693,),
    ),
    Code(
        "SF-SEC-105",
        "Page can be framed (clickjacking)",
        ("headers.clickjacking",),
        passed="Clickjacking protection (frame-ancestors)",
        sources=H,
        preset=Preset(
            why="Another site can load your page in an invisible frame and trick visitors into "
            "clicking buttons they can't see, like 'delete' or 'pay'.",
            steps=(
                "Add frame-ancestors 'none' (or 'self') to your Content-Security-Policy.",
                "For old browsers also send X-Frame-Options: DENY.",
            ),
            snippet=Snippet(
                "HTTP headers",
                "Content-Security-Policy: frame-ancestors 'none'\nX-Frame-Options: DENY",
            ),
            examples=header_examples(
                "X-Frame-Options", "DENY", 'app.use(helmet({ xFrameOptions: { action: "deny" } }))'
            ),
            false_alarm="A page meant to be embedded on other sites (a widget, a video player) "
            "should list those sites in frame-ancestors instead of blocking all framing.",
            refs=(
                owasp_cs("Clickjacking_Defense"),
                mdn_header("X-Frame-Options"),
                (
                    "MDN: CSP frame-ancestors",
                    MDN_HEADERS + "Content-Security-Policy/frame-ancestors",
                ),
            ),
        ),
        owasp=("A02",),
        cwe=(1021,),
    ),
    Code(
        "SF-SEC-106",
        "X-Content-Type-Options missing",
        ("headers.nosniff_missing",),
        passed="X-Content-Type-Options: nosniff",
        sources=H,
        preset=Preset(
            why="Without it, some browsers guess a file's type and may run an uploaded or "
            "mislabelled file as a script. Low risk on its own, but free to fix.",
            steps=("Add X-Content-Type-Options: nosniff to every response.",),
            snippet=Snippet("nginx", 'add_header X-Content-Type-Options "nosniff" always;'),
            examples=header_examples(
                "X-Content-Type-Options",
                "nosniff",
                "app.use(helmet())  // sends X-Content-Type-Options: nosniff by default",
            ),
            refs=(mdn_header("X-Content-Type-Options"),),
        ),
        owasp=("A02",),
        cwe=(693,),
    ),
    Code(
        "SF-SEC-107",
        "Referrer-Policy missing",
        ("headers.referrer_policy_missing",),
        passed="Referrer-Policy",
        sources=H,
        preset=Preset(
            why="Without a policy, full page addresses (which can hold search terms, ids or "
            "reset tokens) are sent to every site you link to or load files from.",
            steps=("Send Referrer-Policy: strict-origin-when-cross-origin on every response.",),
            snippet=Snippet(
                "nginx", 'add_header Referrer-Policy "strict-origin-when-cross-origin" always;'
            ),
            examples=header_examples(
                "Referrer-Policy",
                "strict-origin-when-cross-origin",
                "app.use(helmet({ referrerPolicy: "
                '{ policy: "strict-origin-when-cross-origin" } }))',
            ),
            false_alarm="Current browsers already use strict-origin-when-cross-origin when no "
            "policy is sent, so the risk is mostly with old browsers.",
            refs=(mdn_header("Referrer-Policy"),),
        ),
        owasp=("A02",),
    ),
    Code(
        "SF-SEC-108",
        "Server version shown in headers",
        ("headers.version_leak",),
        passed="No server versions in headers",
        sources=H,
        preset=Preset(
            why="Version numbers tell an attacker exactly which known holes to try. Hiding them "
            "doesn't fix anything, but it stops automated scanners from picking you out.",
            steps=(
                "Turn off version banners in the web server (server_tokens off in nginx, "
                "ServerTokens Prod in Apache).",
                "Remove X-Powered-By in the app framework (Express: app.disable('x-powered-by')).",
                "Keep the software itself up to date: that is the real fix.",
            ),
            snippet=Snippet("nginx", "server_tokens off;"),
            examples=(
                Snippet("nginx", "server_tokens off;"),
                Snippet("Caddy", "example.com {\n  header -Server\n}"),
                Snippet("Apache", "ServerTokens Prod\nServerSignature Off"),
                Snippet(
                    "Next.js", "// next.config.js\nmodule.exports = { poweredByHeader: false }"
                ),
                Snippet("Express", 'app.disable("x-powered-by")'),
                Snippet("PHP (php.ini)", "expose_php = Off"),
            ),
            refs=(mdn_header("Server"), owasp_cs("HTTP_Headers")),
        ),
        owasp=("A02",),
        cwe=(497,),
    ),
    Code(
        "SF-SEC-109",
        "Permissions-Policy missing",
        ("headers.permissions_policy_missing",),
        passed="Permissions-Policy",
        sources=H,
        preset=Preset(
            why="A Permissions-Policy switches off browser features you don't use (camera, "
            "microphone, location), so a script that sneaks onto the page can't ask for them.",
            steps=("Send a Permissions-Policy that turns off the features the site never uses.",),
            snippet=Snippet(
                "HTTP header", "Permissions-Policy: camera=(), microphone=(), geolocation=()"
            ),
            examples=header_examples(
                "Permissions-Policy", "camera=(), microphone=(), geolocation=()"
            ),
            false_alarm="If the site uses one of these features (a map that asks for location), "
            "allow it for your own origin, e.g. geolocation=(self).",
            refs=(mdn_header("Permissions-Policy"),),
        ),
        owasp=("A02",),
        cwe=(693,),
    ),
    Code(
        "SF-SEC-110",
        "Mozilla Observatory grade",
        ("headers.observatory",),
        passed="Mozilla Observatory grade A or B",
        preset=Preset(
            why="Mozilla's HTTP Observatory sums up the same headers and policies as a grade. "
            "A low grade means several of the protections above are missing.",
            steps=(
                "Fix the header issues listed in this section first.",
                "Re-check: the grade follows once the headers are in place.",
            ),
        ),
        owasp=("A02",),
    ),
    # 115 to 118: the policy graded by Google's CSP Evaluator, and the HTTPS-only list
    # (worker.jobs.security.csp_grade, worker.jobs.security.hsts_preload).
    Code(
        "SF-SEC-115",
        "Content security policy allows a host that lets scripts around it",
        ("headers.csp_bypass_host",),
        passed="No allowed host lets scripts around the policy",
        sources=H,
        preset=Preset(
            why="Some big hosts serve files that run whatever script name they are given, like "
            "JSONP addresses or old Angular copies. If your policy allows such a host, an "
            "attacker who can add one tag to your page can load their script through it, and "
            "the browser lets it run.",
            steps=(
                "Replace the host with the exact file addresses you load from it.",
                "Better: give your script tags a nonce and add 'strict-dynamic', so host names no "
                "longer decide what runs.",
            ),
            snippet=Snippet(
                "HTTP header",
                "Content-Security-Policy: script-src 'nonce-{random per response}' "
                "'strict-dynamic'; object-src 'none'; base-uri 'none'",
            ),
            refs=(
                mdn_header("Content-Security-Policy"),
                ("Google: CSP Evaluator", "https://csp-evaluator.withgoogle.com/"),
            ),
        ),
        owasp=("A02",),
        cwe=(693,),
    ),
    Code(
        "SF-SEC-116",
        "Content security policy has gaps",
        ("headers.csp_weak",),
        passed="Content security policy has no gaps",
        sources=H,
        preset=Preset(
            why="A policy can be there and still let an injected script run: a * or a bare "
            "https: allows every site, a missing object-src lets old plugins in, and "
            "'unsafe-eval' turns text into code.",
            steps=(
                "Add object-src 'none' and base-uri 'none'.",
                "Remove * and bare https: or data: from script-src; list the hosts you use.",
                "Deploy, then re-check this issue. The browser console shows anything the new "
                "policy blocks.",
            ),
            snippet=Snippet(
                "HTTP header",
                "Content-Security-Policy: default-src 'self'; script-src 'self'; "
                "object-src 'none'; base-uri 'none'",
            ),
            refs=(mdn_header("Content-Security-Policy"), owasp_cs("Content_Security_Policy")),
        ),
        owasp=("A02",),
        cwe=(693,),
    ),
    Code(
        "SF-SEC-117",
        "Content security policy has mistakes browsers skip",
        ("headers.csp_syntax",),
        passed="Content security policy reads cleanly",
        sources=H,
        preset=Preset(
            why="Browsers skip any part of a policy they can't read. A misspelt directive or a "
            "missing semicolon means that part protects nothing, and nothing warns you.",
            steps=(
                "Check the spelling of each directive against the list on MDN.",
                "Put a semicolon between directives and quotes around keywords like 'self'.",
            ),
            refs=(mdn_header("Content-Security-Policy"),),
        ),
        owasp=("A02",),
    ),
    Code(
        "SF-SEC-118",
        "Domain not on the browsers' HTTPS-only list",
        ("headers.hsts_preload",),
        passed="Domain on the browsers' HTTPS-only list",
        sources=H,
        preset=Preset(
            why="Browsers keep a built-in list of names that only ever load over https. A name "
            "on it is safe from the very first visit; without it, that first visit can still "
            "be pushed onto plain http before your HSTS header arrives.",
            steps=(
                "Check every subdomain works over https.",
                "Send Strict-Transport-Security with a max-age of at least one year, "
                "includeSubDomains and preload on the main domain.",
                "Submit the main domain at hstspreload.org. Getting it into browsers takes a "
                "few weeks.",
            ),
            snippet=Snippet(
                "HTTP header",
                "Strict-Transport-Security: max-age=63072000; includeSubDomains; preload",
            ),
            false_alarm="Leaving the list takes months, so only join once every subdomain, now "
            "and later, will serve https.",
            refs=(
                ("HSTS Preload List Submission", "https://hstspreload.org/"),
                mdn_header("Strict-Transport-Security"),
            ),
        ),
        owasp=("A04",),
        cwe=(319,),
    ),
    Code("SF-SEC-199", "Other header finding", ("headers.",), catch_all=True, owasp=("A02",)),
]
