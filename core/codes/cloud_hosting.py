"""SF codes for the Netlify, Render, Fly.io, Railway and Firebase account checks, with our preset
text. A code number has three digits and every hundred of SF-CLD is taken, so these sit below 100,
ten per provider: Netlify 011, Render 021 and 022, Fly.io 031, Railway 041, Firebase 051 to 054.
The catalogue lists them under Other until the owner picks a home for them.
Uses: core.codes.model. Used by: core.codes.
"""

from core.codes.model import Code, Preset

MISCONFIG = ("A02",)  # OWASP Top 10:2025 Security Misconfiguration
CRYPTO = ("A04",)  # OWASP Top 10:2025 Cryptographic Failures
ACCESS = ("A01",)  # OWASP Top 10:2025 Broken Access Control
CLEARTEXT = 319  # CWE: cleartext transmission of sensitive information
OPEN_TO_ALL = 1327  # CWE: binding to an unrestricted address
NO_AUTH = 306  # CWE: missing authentication for a critical function
ENUMERATION = 204  # CWE: observable response discrepancy

_RECHECK = "Run the check on the Cloud page to confirm."
_REDIRECTS_ALREADY = (
    "If the app itself redirects every HTTP request to HTTPS, the result is the same: mark it "
    "as expected."
)

NETLIFY_HTTPS_REF = (
    "Netlify: HTTPS (SSL)",
    "https://docs.netlify.com/manage/domains/secure-domains-with-https/https-ssl/",
)
RENDER_PG_REF = (
    "Render: connecting to Postgres (access control)",
    "https://render.com/docs/postgresql-creating-connecting",
)
RENDER_KV_REF = ("Render: Key Value", "https://render.com/docs/key-value")
FLY_SERVICES_REF = (
    "Fly.io: app configuration (force_https)",
    "https://docs.fly.io/reference/configuration",
)
RAILWAY_TCP_REF = (
    "Railway: TCP proxy",
    "https://docs.railway.com/networking/tcp-proxy",
)
RAILWAY_PRIVATE_REF = (
    "Railway: private networking",
    "https://docs.railway.com/networking/private-networking",
)
FIREBASE_INSECURE_REF = (
    "Firebase: fix insecure rules",
    "https://firebase.google.com/docs/rules/insecure-rules",
)
FIREBASE_RULES_REF = (
    "Firebase: get started with Security Rules",
    "https://firebase.google.com/docs/rules/get-started",
)
FIREBASE_ANON_REF = (
    "Firebase: anonymous authentication",
    "https://firebase.google.com/docs/auth/web/anonymous-auth",
)
FIREBASE_ENUM_REF = (
    "Google Cloud: email enumeration protection",
    "https://docs.cloud.google.com/identity-platform/docs/admin/email-enumeration-protection",
)


def _render_open(number: int, what: str, prefix: str, ref: tuple[str, str]) -> Code:
    return Code(
        f"SF-CLD-{number:03d}",
        f"Render {what} accepts connections from any address",
        (prefix,),
        attack=("T1133",),
        owasp=MISCONFIG,
        cwe=(OPEN_TO_ALL,),
        preset=Preset(
            why=f"This {what}'s access list lets every address on the internet connect. Its "
            "rule for 0.0.0.0/0 leaves the password as all that stands between it and "
            "automated guessing or a leaked connection string.",
            steps=(
                f"In Render, open the {what}, then Networking, Access control.",
                "Delete the rule for 0.0.0.0/0.",
                "Add your own address only if you connect from your computer. Services on "
                "Render in the same region use the internal address and need no rule.",
                _RECHECK,
            ),
            false_alarm="SecFlash reads the access list and hasn't tried to connect. If "
            "something outside Render with a changing address has to reach it, mark it as "
            "expected.",
            refs=(ref,),
        ),
    )


CLOUD_HOSTING: tuple[Code, ...] = (
    Code(
        "SF-CLD-011",
        "Netlify site doesn't force HTTPS",
        ("cloud.netlify.no_force_https.",),
        owasp=CRYPTO,
        cwe=(CLEARTEXT,),
        preset=Preset(
            why="Visitors who arrive over plain HTTP on the site's own domain stay on it. On "
            "HTTP anyone on the network can read the page and change it on the way.",
            steps=(
                "In Netlify, open the site, then Domain management, HTTPS.",
                "Check that the certificate is in place, then turn on Force HTTPS.",
                "Open the http:// address to check it now redirects.",
            ),
            false_alarm="Netlify reports the switch as off for this site. If the http:// "
            "address already redirects when you open it, mark it as expected.",
            refs=(NETLIFY_HTTPS_REF,),
        ),
    ),
    _render_open(21, "Postgres database", "cloud.render.postgres_open.", RENDER_PG_REF),
    _render_open(22, "Key Value instance", "cloud.render.keyvalue_open.", RENDER_KV_REF),
    Code(
        "SF-CLD-031",
        "Fly.io app answers plain HTTP without a redirect",
        ("cloud.fly.http_not_forced.",),
        owasp=CRYPTO,
        cwe=(CLEARTEXT,),
        preset=Preset(
            why="A public port of this app serves it over plain HTTP and doesn't send visitors "
            "on to HTTPS. On HTTP anyone on the network can read the page and change it on the "
            "way.",
            steps=(
                "Open the app's fly.toml.",
                "Under [http_service] set force_https = true. With [[services]], set it on "
                "the port that has the http handler.",
                "Run fly deploy, then open the http:// address to check it redirects.",
            ),
            false_alarm=_REDIRECTS_ALREADY,
            refs=(FLY_SERVICES_REF,),
        ),
    ),
    Code(
        "SF-CLD-041",
        "Railway database is reachable from the internet",
        ("cloud.railway.public_database.",),
        attack=("T1133",),
        owasp=MISCONFIG,
        cwe=(OPEN_TO_ALL,),
        preset=Preset(
            why="A TCP proxy publishes this service's database port on a public address. "
            "Anyone on the internet can try to connect, and the password is all that stands "
            "between it and automated guessing or a leaked connection string.",
            steps=(
                "In Railway, open the service, then Settings, Networking.",
                "Remove the TCP proxy.",
                "Point your other services at the private address (the "
                "RAILWAY_PRIVATE_DOMAIN name) instead of the public one.",
                _RECHECK,
            ),
            false_alarm="Railway's database templates switch the proxy on, and you need it to "
            "connect from your own computer or from a host outside Railway. If that's on "
            "purpose, mark it as expected.",
            refs=(RAILWAY_TCP_REF, RAILWAY_PRIVATE_REF),
        ),
    ),
    Code(
        "SF-CLD-051",
        "Firebase rules let anyone read or write everything",
        ("cloud.firebase.rules_open.",),
        attack=("T1530",),
        owasp=ACCESS,
        cwe=(NO_AUTH,),
        preset=Preset(
            why="A rule that covers every path allows reading or writing with no condition. "
            "Anyone who knows the project id, which every visitor's browser is given, can read "
            "or change all of it without signing in. Test mode writes exactly this rule.",
            steps=(
                "In the Firebase console, open Firestore Database (or Storage), then Rules.",
                "Delete the match for every path that says allow ... if true, or the test-mode "
                "rule with a date.",
                "Write a match per collection or folder that checks request.auth, such as "
                "allow read, write: if request.auth != null && request.auth.uid == userId.",
                "Publish, then try the app signed out to check it is refused.",
            ),
            false_alarm="SecFlash reads the published rules as text and sends nothing to the "
            "database. It flags only a rule on every path with no condition; a collection you "
            "opened on purpose is never flagged. If the whole database is meant to be public "
            "and read-only, mark it as expected.",
            refs=(FIREBASE_INSECURE_REF, FIREBASE_RULES_REF),
        ),
    ),
    Code(
        "SF-CLD-052",
        "Firebase test rules have run out",
        ("cloud.firebase.rules_expired.",),
        owasp=MISCONFIG,
        preset=Preset(
            why="A test-mode rule that let everyone read and write has passed its date. It "
            "allows nothing now, so any part of your app that relied on it is refused, and "
            "until that date everything it covered was open to anyone.",
            steps=(
                "In the Firebase console, open Firestore Database (or Storage), then Rules.",
                "Remove the rule with request.time < timestamp.date(...).",
                "Write rules per collection or folder that check request.auth, and publish.",
            ),
            false_alarm="If other rules already cover what your app does, the leftover rule "
            "does no harm: remove it or mark this as expected.",
            refs=(FIREBASE_INSECURE_REF,),
        ),
    ),
    Code(
        "SF-CLD-053",
        "Firebase anonymous sign-in is on",
        ("cloud.firebase.anonymous_signin",),
        owasp=MISCONFIG,
        preset=Preset(
            why="Anyone can get a signed-in session without an account. A rule that only asks "
            "for a signed-in user (request.auth != null) then lets everyone in.",
            steps=(
                "If your app has no guest sessions: in the Firebase console, open "
                "Authentication, Sign-in method, and turn off Anonymous.",
                "If it does: make sure your rules check who the user is "
                "(request.auth.uid), not only that there is one.",
            ),
            false_alarm="Guest carts and try-before-you-sign-up flows use it on purpose: mark "
            "it as expected.",
            refs=(FIREBASE_ANON_REF,),
        ),
    ),
    Code(
        "SF-CLD-054",
        "Firebase email enumeration protection is off",
        ("cloud.firebase.email_enumeration",),
        owasp=MISCONFIG,
        cwe=(ENUMERATION,),
        preset=Preset(
            why="The sign-in answers tell whether an email address has an account. Someone can "
            "test a list of addresses against your app and learn who your users are.",
            steps=(
                "In the Firebase console, open Authentication, Settings, User actions.",
                "Turn on Email enumeration protection and save.",
            ),
            false_alarm="Some older sign-in flows that look up the methods for an email stop "
            "working with it on; if you rely on one, mark it as expected.",
            refs=(FIREBASE_ENUM_REF,),
        ),
    ),
)
