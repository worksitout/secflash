"""The OWASP Top 10 (web applications) categories that SF codes are labelled with: the edition, the
ten categories (id, name, owasp.org page), and the Security and Exposure codes that have no OWASP
category on purpose, each with the reason. The labels themselves live on each Code (`owasp`, and
`cwe` where one or two CWEs clearly fit). A label says which category a finding belongs to; it is
not an OWASP audit. Uses: nothing. Used by: core.codes, core.codes.export, tests/test_codes.py.
"""

from dataclasses import dataclass

# Checked against https://top10.owasp.org/2025/ (owasp.org/Top10/2025 redirects there) on
# 2026-10-23: the "OWASP Top 10:2025 Release", no newer edition.
OWASP_EDITION = "2025"
OWASP_TITLE = f"OWASP Top 10:{OWASP_EDITION}"
_BASE = f"https://top10.owasp.org/{OWASP_EDITION}/"


@dataclass(frozen=True)
class OwaspCategory:
    id: str  # "A05"
    name: str  # "Injection"
    url: str  # the category's page on owasp.org
    about: str  # what the category means, in one plain sentence (for tooltips)

    @property
    def label(self) -> str:
        """ "A05:2025 Injection", the way OWASP writes it."""
        return f"{self.id}:{OWASP_EDITION} {self.name}"


def _cat(n: int, name: str, about: str) -> OwaspCategory:
    cid = f"A{n:02d}"
    slug = name.replace(" ", "_")
    return OwaspCategory(cid, name, f"{_BASE}{cid}_{OWASP_EDITION}-{slug}/", about)


OWASP_TOP10: tuple[OwaspCategory, ...] = (
    _cat(
        1,
        "Broken Access Control",
        "People can see or change what they shouldn't, like another user's data or an admin page.",
    ),
    _cat(
        2,
        "Security Misconfiguration",
        "A setting is wrong or left at its default: missing headers, debug pages left on, "
        "permissions that are too open.",
    ),
    _cat(
        3,
        "Software Supply Chain Failures",
        "Risk from code you didn't write: outdated or compromised packages, build tools and the "
        "services that ship your app.",
    ),
    _cat(
        4,
        "Cryptographic Failures",
        "Data isn't protected well enough on the way or where it's stored: weak, old or missing "
        "encryption.",
    ),
    _cat(
        5,
        "Injection",
        "Outside input ends up run as code or as a query: SQL injection, cross-site scripting, "
        "command injection.",
    ),
    _cat(
        6,
        "Insecure Design",
        "The flaw is in how a feature was planned, not a coding slip: no limits, or a step that "
        "can be skipped.",
    ),
    _cat(
        7,
        "Authentication Failures",
        "Logging in can be abused: weak passwords allowed, no limit on tries, sessions that never "
        "end.",
    ),
    _cat(
        8,
        "Software or Data Integrity Failures",
        "Code or data is trusted without checking nobody changed it, like scripts loaded from "
        "other sites with no integrity check.",
    ),
    _cat(
        9,
        "Security Logging and Alerting Failures",
        "An attack wouldn't be noticed: important events aren't logged, or nobody gets alerted.",
    ),
    _cat(
        10,
        "Mishandling of Exceptional Conditions",
        "Errors and odd input aren't handled safely: crashes, error details shown to visitors, "
        "or failing open.",
    ),
)
OWASP_BY_ID = {c.id: c for c in OWASP_TOP10}

# Security and Exposure codes without an OWASP category, and why. tests/test_codes.py fails when a
# Security or Exposure code has neither a label nor a line here. Email and Speed codes are only
# labelled where one honestly fits (see docs: "OWASP Top 10"), so they aren't listed.
NO_OWASP: dict[str, str] = {
    # Catch-alls: different finding kinds land here, so no one category is always true.
    "SF-SEC-099": "catch-all for any security finding",
    "SF-SEC-307": "catch-all for Nuclei templates; most matches are facts about the host",
    "SF-SEC-399": "catch-all for hosting findings",
    "SF-SEC-499": "catch-all for script findings",
    "SF-SEC-599": "catch-all for privacy findings",
    "SF-SEC-681": "catch-all for the API test: crashes, but also answers outside the description",
    "SF-SEC-699": "catch-all for ZAP rules without their own code",
    "SF-SEC-711": "catch-all for code patterns",
    "SF-SEC-799": "catch-all for code findings",
    "SF-SEC-899": "catch-all for workflow audits not filed under a code yet",
    "SF-SEC-898": "catch-all for pipeline rules not filed under a code yet",
    # Store rules: what Apple and Google ask for, not a weakness in the app.
    "SF-SEC-901": "account deletion is an app store rule, not a security weakness",
    "SF-SEC-902": "Sign in with Apple is an app store rule, not a security weakness",
    "SF-SEC-903": "iOS purpose texts are an app store rule, not a security weakness",
    "SF-SEC-904": "the iOS privacy manifest is an app store rule, not a security weakness",
    "SF-SEC-905": "the tracking prompt is an app store and privacy rule, not a weakness",
    "SF-SEC-906": "Google Play's target level is a store rule, not a security weakness",
    "SF-EXP-699": "catch-all for mobile build findings",
    "SF-EXP-099": "catch-all for exposure findings",
    "SF-EXP-499": "catch-all for other readable files",
    # Defence in depth or inventory, not a weakness OWASP lists.
    "SF-SEC-301": "having no web firewall is missing defence in depth, not a flaw in the app",
    "SF-SEC-304": "a list of subdomains is an inventory fact",
    "SF-SEC-306": "a test host named in DNS records may not be reachable at all",
    # Privacy law and licences: real issues, but not OWASP Top 10 categories.
    "SF-SEC-502": "cookie consent is a privacy-law (ePrivacy, GDPR) matter",
    "SF-SEC-504": "data leaving the EU is a GDPR matter",
    "SF-SEC-505": "personal data given to an advertiser is a GDPR consent matter",
    "SF-SEC-506": "tracking after a refusal is a privacy-law (ePrivacy, GDPR) matter",
    "SF-SEC-507": "tracking before consent is a privacy-law (ePrivacy, GDPR) matter",
    "SF-SEC-714": "a copyleft licence is a legal matter, not a security flaw",
    "SF-EXP-608": "a list of permissions is something to review, and a store rule",
    "SF-EXP-623": "a permission's reason text is an App Store review rule",
    "SF-SEC-715": "a weak copyleft licence is a legal matter, not a security flaw",
    # ZAP's informational rules: hints to look at, not weaknesses on their own.
    "SF-SEC-633": "ZAP asks to re-examine cache headers; informational",
    "SF-SEC-634": "ZAP notes cacheable content; informational",
    "SF-SEC-640": "timestamps in responses are almost always harmless",
    "SF-SEC-642": "Base64 in a response is informational",
    "SF-SEC-643": "a hash in a response is informational",
    "SF-SEC-644": "ZAP notes the site is a modern web app; informational",
    "SF-SEC-645": "ZAP notes where a session token is set; informational",
    # Exposure hints that are fine on their own; the weakness, if any, is elsewhere.
    "SF-EXP-102": "readable code only makes other weaknesses easier to find",
    "SF-EXP-201": "a route's name is only a problem if the route trusts the visitor",
    "SF-EXP-204": "a public API description is often intended",
    "SF-EXP-209": "WebMCP tool declarations are new; OWASP has no category for them yet",
    "SF-EXP-212": "a Firebase address is public by design; its security rules decide",
    "SF-EXP-303": "the Supabase anon key is public by design",
    "SF-EXP-306": "these keys are meant to be public",
}
