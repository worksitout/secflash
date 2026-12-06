"""Hosting and firewall vendors the fake test site can pose as: the headers every response carries
and how the vendor's firewall answers when it blocks (status, headers, the challenge or block
page). Header values and page markers follow what the real platforms send; see core/host_block.py
for the sources. "files" is where the vendor's challenge scripts live: the site serves them even
while it blocks, as the real edge does.
Uses: nothing. Used by: tests.site.server.
"""

VENDORS: dict[str, dict[str, object]] = {
    "vercel": {
        "server": "Vercel",
        "headers": {"X-Vercel-Id": "fra1::iad1::fake-1729000000000"},
        "files": "/.well-known/vercel/security/",
        "block": (
            403,
            {"X-Vercel-Mitigated": "challenge", "X-Vercel-Challenge-Token": "2.1729000000.60.fake"},
            b"<html><head><title>Vercel Security Checkpoint</title>"
            b'<script src="/.well-known/vercel/security/static/challenge.v2.min.js"></script>'
            b"</head><body></body></html>",
        ),
    },
    "cloudflare": {
        "server": "cloudflare",
        "headers": {"CF-RAY": "8a1b2c3d4e5f6a7b-FRA"},
        "files": "/cdn-cgi/challenge-platform/",
        "block": (
            403,
            {"cf-mitigated": "challenge"},
            b"<html><head><title>Just a moment...</title>"
            b'<script src="/cdn-cgi/challenge-platform/h/g/orchestrate/chl_page/v1"></script>'
            b"</head></html>",
        ),
    },
    # AWS WAF's challenge answers 202 with x-amzn-waf-action.
    "aws": {
        "server": "CloudFront",
        "headers": {"X-Amz-Cf-Id": "fake-cf-id"},
        "files": "/__challenge/",
        "block": (
            202,
            {"x-amzn-waf-action": "challenge"},
            b"<html><head><title></title></head><body></body></html>",
        ),
    },
    "akamai": {
        "server": "AkamaiGHost",
        "headers": {},
        "files": "/_sec/cp_challenge/",
        "block": (
            403,
            {},
            b"<html><head><title>Access Denied</title></head><body><h1>Access Denied</h1>"
            b"Reference #18.2d351ab8.1729000000.2c2e0b5</body></html>",
        ),
    },
    "datadome": {
        "server": "nginx",
        "headers": {},
        "files": "/__challenge/",
        "block": (
            403,
            {"X-DataDome": "protected"},
            b"<html><head><title>You have been blocked</title></head><body></body></html>",
        ),
    },
    "imperva": {
        "server": "nginx",
        "headers": {"X-Iinfo": "9-1234567-0 0NNN RT(1729000000000 0) q(0 -1 -1 -1) r(0 -1)"},
        "files": "/_Incapsula_Resource",
        "block": (
            403,
            {},
            b"<html><body>Request unsuccessful. Incapsula incident ID: 0-1234567890</body></html>",
        ),
    },
    # A challenge page that names no vendor in its headers: only its scripts give it away.
    "checkpoint": {
        "server": "nginx",
        "headers": {},
        "files": "/.well-known/vercel/security/",
        "block": (
            403,
            {},
            b"<html><head>"
            b'<script src="/.well-known/vercel/security/static/challenge.v2.min.js"></script>'
            b"</head><body></body></html>",
        ),
    },
}

# The app's own 403: a login wall with the site's own script and a password field.
LOGIN_WALL = (
    b"<html><head><title>Sign in</title>"
    b'<script src="/static/app.js"></script></head><body>'
    b'<form method="post" action="/login"><input name="email">'
    b'<input type="password" name="password"><button>Sign in</button></form></body></html>'
)
# A page with no script at all.
NO_SCRIPTS = b"<html><head><title>Plain</title></head><body><h1>Hello</h1></body></html>"
