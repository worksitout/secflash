"""Tells a host's firewall block apart from a real error: from one response's status, headers and
the start of its body, names the vendor and the kind of block (challenge, deny, rate_limit), or
returns None. Also names the edge network in front of a site whose platform always has a firewall,
and tells whether a page a browser loaded is a firewall's page and not the site (visit_block).

Header signals come first; body text is only a second signal, for vendors whose header is shared
with ordinary responses. Standard library only, so the load test's Locust subprocess imports a copy.
Uses: nothing. Used by: worker.jobs.load_test (and its locustfile), worker.jobs.waf_present,
worker.jobs.security.headers, worker.jobs.host_blocks, worker.jobs.visit_block.
"""

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass

CHALLENGE = "challenge"  # the host wants proof of a real browser (a JS check or a CAPTCHA)
DENY = "deny"  # the host refused the request outright
RATE_LIMIT = "rate_limit"  # the host is slowing this client down (429)

GENERIC = ""  # vendor of a plain 429 that names no vendor

Headers = Mapping[str, str] | Iterable[tuple[str, str]]


@dataclass(frozen=True)
class HostBlock:
    vendor: str  # "Vercel", "Cloudflare", ... or "" for a plain 429
    kind: str  # CHALLENGE, DENY or RATE_LIMIT
    evidence: str  # the header or text that gave it away, e.g. "x-vercel-mitigated: challenge"

    def as_dict(self) -> dict[str, str]:
        return {"vendor": self.vendor, "kind": self.kind, "evidence": self.evidence}


def _norm(headers: Headers) -> dict[str, str]:
    """Lower-case names; repeated headers joined with ', '."""
    items = headers.items() if isinstance(headers, Mapping) else headers
    out: dict[str, str] = {}
    for k, v in items:
        key = str(k).lower()
        out[key] = f"{out[key]}, {v}" if key in out else str(v)
    return out


def _text(body: str | bytes) -> str:
    raw = body[:8192]
    return raw.decode("utf-8", "replace") if isinstance(raw, bytes) else raw


def _has(body: str, *patterns: str) -> str:
    """The first pattern found in the body (case-insensitive), or ""."""
    for p in patterns:
        if re.search(p, body, re.IGNORECASE):
            return p.replace("\\", "")
    return ""


def detect_block(status: int, headers: Headers, body: str | bytes = "") -> HostBlock | None:
    """None when the response is not a host block (a normal page, a plain 403 or 404 from the
    app's own server, a real 5xx)."""
    h = _norm(headers)
    text = _text(body)
    # A proxy on the way may add its own Server header; any of them can name the vendor.
    servers = {s.strip().lower() for s in h.get("server", "").split(",")}

    # Vercel. Deny returns 403; challenge shows the "Vercel Security Checkpoint" page; WAF rate
    # limits answer 429. https://vercel.com/docs/vercel-firewall/firewall-concepts and
    # https://vercel.com/docs/vercel-firewall/vercel-waf/custom-rules. Vercel doesn't document
    # the x-vercel-mitigated header itself; its values (challenge, deny) are as seen on blocked
    # responses, e.g.https://community.vercel.com/t/production-api-and-vercel-dev-blocked-by-x-vercel-mitigated-challenge-403-false-cors/41873
    mitigated = h.get("x-vercel-mitigated", "").strip().lower()
    if mitigated:
        kind = DENY if mitigated == "deny" else CHALLENGE
        return HostBlock("Vercel", kind, f"x-vercel-mitigated: {mitigated}")
    if "x-vercel-challenge-token" in h:
        return HostBlock("Vercel", CHALLENGE, "x-vercel-challenge-token header")
    vercel = "vercel" in servers or "x-vercel-id" in h
    if vercel and status in (403, 429):
        if hit := _has(text, r"<title>Vercel Security Checkpoint</title>"):
            return HostBlock("Vercel", CHALLENGE, hit)
        if status == 429:
            return HostBlock("Vercel", RATE_LIMIT, "429 from Vercel")

    # Cloudflare: "cf-mitigated: challenge" is set on every challenge page, and challenge is its
    # only value. https://developers.cloudflare.com/cloudflare-challenges/challenge-types/challenge-pages/detect-response/
    if h.get("cf-mitigated", "").strip().lower() == "challenge":
        return HostBlock("Cloudflare", CHALLENGE, "cf-mitigated: challenge")
    cloudflare = "cf-ray" in h or "cloudflare" in servers
    # cf-ray is on every proxied response, the app's own 403s too: the page must be Cloudflare's.
    # Its 5xx error pages (origin down) share the markup, so deny markers count on a 403 only.
    if cloudflare and status in (403, 429, 503):
        if status == 429 or _has(text, r"error code:? ?1015", r"You are being rate limited"):
            return HostBlock("Cloudflare", RATE_LIMIT, f"{status} from Cloudflare")
        if hit := _has(text, r"/cdn-cgi/challenge-platform", r"<title>Just a moment\.\.\.</title>"):
            return HostBlock("Cloudflare", CHALLENGE, hit)
    cf_deny = _has(
        text,
        r"Attention Required! \| Cloudflare",
        r"Sorry, you have been blocked",
        r"cf-error-details",
    )
    if cloudflare and status == 403 and cf_deny:
        return HostBlock("Cloudflare", DENY, cf_deny)

    # AWS WAF: CAPTCHA answers 405 and challenge 202, both with x-amzn-waf-action.
    # https://docs.aws.amazon.com/waf/latest/developerguide/waf-captcha-and-challenge-actions.html
    waf_action = h.get("x-amzn-waf-action", "").strip().lower()
    if waf_action in ("captcha", "challenge"):
        return HostBlock("AWS WAF", CHALLENGE, f"x-amzn-waf-action: {waf_action}")
    # AWS WAF Block returns 403 through CloudFront, which can't tell it from the origin's own 403,
    # so only CloudFront's "Request blocked" page counts.
    # https://docs.aws.amazon.com/waf/latest/developerguide/cloudfront-waf-use-cases.html
    # https://repost.aws/knowledge-center/cloudfront-error-request-blocked
    cloudfront_page = _has(text, r"Generated by cloudfront \(CloudFront\)")
    if status == 403 and cloudfront_page and _has(text, r"Request blocked"):
        return HostBlock("AWS WAF", DENY, "CloudFront 403 'Request blocked' page")

    # Akamai: the edge's own block page (Server: AkamaiGHost, "Access Denied", "Reference #").
    # Akamai publishes no reference for this page; signature as served on real edge blocks and
    # used by wafw00f's kona plugin (https://github.com/EnableSecurity/wafw00f).
    akamai = "akamaighost" in servers and status == 403
    if akamai and (hit := _has(text, r"<title>Access Denied</title>", r"Reference #\d")):
        return HostBlock("Akamai", DENY, hit)

    # Imperva (Incapsula): the block page carries an "Incapsula incident ID", sometimes with a 200.
    # Imperva sets X-Iinfo / X-CDN: Imperva on proxied responses. Signatures as used by wafw00f's
    # incapsula plugin (https://github.com/EnableSecurity/wafw00f) and https://http.dev/x-iinfo
    if hit := _has(text, r"Incapsula incident ID"):
        return HostBlock("Imperva", DENY, hit)
    imperva = "x-iinfo" in h or "incapsula" in h.get("x-cdn", "").lower()
    if imperva and status in (403, 429):
        kind = RATE_LIMIT if status == 429 else DENY
        return HostBlock("Imperva", kind, f"{status} with Imperva headers")

    # Sucuri: X-Sucuri-Block on blocked requests; the block page says "Sucuri Website Firewall".
    # Sucuri documents its X-Sucuri-ID / cache headers:
    # https://kb.sucuri.net/firewall/Troubleshooting/investigating-cache-headers
    # The block signatures follow wafw00f's sucuri plugin (https://github.com/EnableSecurity/wafw00f).
    if "x-sucuri-block" in h:
        return HostBlock("Sucuri", DENY, f"x-sucuri-block: {h['x-sucuri-block']}")
    sucuri = ("x-sucuri-id" in h or any(s.startswith("sucuri") for s in servers)) and status in (
        403,
        429,
    )
    if sucuri and (hit := _has(text, r"Sucuri Website Firewall", r"sucuri[-_]firewall[-_]block")):
        return HostBlock("Sucuri", RATE_LIMIT if status == 429 else DENY, hit)

    # DataDome: a block takes the status DataDome's API chose (403 in its example) and passes its
    # headers on, X-DataDome among them. https://docs.datadome.co/reference/validate-request
    if "x-datadome" in h and status in (401, 403, 429):
        return HostBlock("DataDome", CHALLENGE, f"{status} with x-datadome: {h['x-datadome']}")
    if status in (401, 403) and (hit := _has(text, r"captcha-delivery\.com")):
        return HostBlock("DataDome", CHALLENGE, hit)

    # Fastly Next-Gen WAF (Signal Sciences) blocks with 406 unless a custom code is set.
    # https://www.fastly.com/documentation/reference/changes/2022/02/custom-response-codes/
    fastly = "x-fastly-request-id" in h or "x-sigsci-requestid" in h
    fastly = fastly or bool(re.match(r"cache-[a-z]{3}", h.get("x-served-by", "")))
    if fastly and status == 406:
        return HostBlock("Fastly", DENY, "406 from Fastly (Next-Gen WAF block)")

    # Netlify rate limiting blocks with 429.
    # https://docs.netlify.com/manage/security/secure-access-to-sites/rate-limiting/
    netlify = "netlify" in servers or "x-nf-request-id" in h
    if netlify and status == 429:
        return HostBlock("Netlify", RATE_LIMIT, "429 from Netlify")

    # Any other 429 Too Many Requests, usually with Retry-After.
    # https://www.rfc-editor.org/rfc/rfc6585#section-4
    if status == 429:
        retry = h.get("retry-after", "")
        return HostBlock(
            GENERIC, RATE_LIMIT, f"429 Too Many Requests, Retry-After: {retry or 'none'}"
        )
    return None


# Scripts only a vendor's challenge page loads, never the site's own pages. A page whose every
# script is one of these is the challenge, whatever status it came with.
# Vercel: the Security Checkpoint's files, as served on a challenged visit (seen 2026-11-11).
# Cloudflare: the challenge page's orchestrate script; its other /cdn-cgi/challenge-platform
# scripts (JavaScript detections) are also added to ordinary pages.
# https://developers.cloudflare.com/cloudflare-challenges/challenge-types/javascript-detections/
# DataDome: its CAPTCHA and block pages load from captcha-delivery.com.
_CHALLENGE_ONLY: list[tuple[str, str]] = [
    ("Vercel", r"/\.well-known/vercel/security/"),
    ("Cloudflare", r"/cdn-cgi/challenge-platform/h/[^/]+/orchestrate/"),
    ("DataDome", r"//[^/]*captcha-delivery\.com/"),
]
# Scripts a vendor's bot protection also adds to ordinary pages, so they mark a block only when
# the page came with a refusal status and has no other script.
# AWS WAF: https://docs.aws.amazon.com/waf/latest/developerguide/waf-js-challenge-api.html
# Akamai and Imperva publish no reference; paths as used by wafw00f's plugins.
_VENDOR_SCRIPTS: list[tuple[str, str]] = [
    ("Cloudflare", r"/cdn-cgi/challenge-platform/"),
    ("AWS WAF", r"//[^/]*\.awswaf\.com/"),
    ("Akamai", r"/_sec/cp_challenge/|/akam/\d+/"),
    ("Imperva", r"/_Incapsula_Resource"),
    ("DataDome", r"//[^/]*datadome\.co/"),
]
# The statuses a firewall refuses or challenges with (202 and 405 are AWS WAF's).
REFUSAL_STATUSES = frozenset({202, 401, 403, 405, 406, 429, 503})


_CHALLENGE_PATH = re.compile(
    r"/\.well-known/vercel/security/|/cdn-cgi/(challenge-platform|l/chk_)|/_Incapsula_Resource"
    r"|/_sec/cp_challenge/",
    re.IGNORECASE,
)


def is_challenge_path(address: str) -> bool:
    """Whether an address (a URL or a finding's location) is a firewall's own challenge file,
    not something the app serves: a finding about it is the firewall's, never the app's."""
    return bool(_CHALLENGE_PATH.search(address or ""))


def page_data_is_blocked(pages: Iterable[Mapping[str, object]]) -> bool:
    """Whether the stored pages of a page visit (url, status, scripts[{url}]) were all a firewall's
    page. For visits saved before results carried a block marker: they have no body or headers
    left, so only the status and the script files can tell."""
    seen = False
    for p in pages:
        seen = True
        scripts = p.get("scripts")
        urls = (
            [str(s.get("url", "")) for s in scripts if isinstance(s, Mapping)]
            if isinstance(scripts, list)
            else []
        )
        status = p.get("status")
        if visit_block(status if isinstance(status, int) else None, {}, b"", urls) is None:
            return False
    return seen


def _only_scripts(urls: list[str], table: list[tuple[str, str]]) -> str:
    """The vendor whose files are the page's every script, or ""."""
    for vendor, pattern in table:
        if all(re.search(pattern, u, re.IGNORECASE) for u in urls):
            return vendor
    return ""


def visit_block(
    status: int | None, headers: Headers, body: str | bytes, scripts: Iterable[str]
) -> HostBlock | None:
    """Whether the page a browser got is a firewall's challenge or block page and not the site.
    scripts: the addresses of every script file the page loaded. None for the site's own answer,
    whatever its status: the app's own 403 or login wall, a page with no scripts at all."""
    block = detect_block(status or 0, headers, body)
    if block is not None:
        return block
    urls = [u for u in scripts if u]
    if not urls:
        return None
    vendor = _only_scripts(urls, _CHALLENGE_ONLY)
    if not vendor and status in REFUSAL_STATUSES:
        vendor = _only_scripts(urls, _VENDOR_SCRIPTS)
    if not vendor:
        return None
    return HostBlock(vendor, CHALLENGE, f"the page's only scripts are {vendor}'s challenge files")


# Platforms whose edge always runs a firewall in front of every site on them, so serving through
# them means a WAF is there even when no request was blocked. A CDN alone (CloudFront, Fastly,
# Akamai, Netlify) doesn't qualify: their WAF is a separate, optional product.
# Vercel Firewall (DDoS mitigation and custom rules on all plans): https://vercel.com/docs/vercel-firewall
# Cloudflare WAF (on all plans): https://developers.cloudflare.com/waf/
# Sucuri and Imperva are firewall services; DataDome is bot protection.
_EDGE_FIREWALLS: list[tuple[str, str, str, str]] = [
    # (header, value regex, vendor, firewall name)
    ("x-vercel-id", r".+", "Vercel", "Vercel Firewall"),
    # Server may hold several values joined by ", " when a proxy adds its own.
    ("server", r"(^|,\s*)vercel\s*(,|$)", "Vercel", "Vercel Firewall"),
    ("cf-ray", r".+", "Cloudflare", "Cloudflare"),
    ("server", r"(^|,\s*)cloudflare", "Cloudflare", "Cloudflare"),
    ("x-sucuri-id", r".+", "Sucuri", "Sucuri Website Firewall"),
    ("server", r"(^|,\s*)sucuri", "Sucuri", "Sucuri Website Firewall"),
    ("x-iinfo", r".+", "Imperva", "Imperva Cloud WAF"),
    ("x-cdn", r"incapsula|imperva", "Imperva", "Imperva Cloud WAF"),
    ("x-datadome", r".+", "DataDome", "DataDome bot protection"),
]


def edge_firewall(headers: Headers) -> tuple[str, str, str] | None:
    """(vendor, firewall name, the header that showed it) when a response came through a platform
    that always has a firewall in front, else None."""
    h = _norm(headers)
    for name, pattern, vendor, firewall in _EDGE_FIREWALLS:
        value = h.get(name)
        if value is not None and re.search(pattern, value.strip(), re.IGNORECASE):
            return vendor, firewall, f"{name}: {value[:80]}"
    return None
