"""Cleans a ZAP report before it becomes findings: drops "header missing" alerts that describe
something other than the app's own pages, so ZAP doesn't contradict SecFlash's headers check.

- A firewall challenge page (Vercel, Cloudflare...) has none of the app's headers. When ZAP got
  one, another alert shows the block header (10096 Timestamp Disclosure flags the timestamp in
  x-vercel-challenge-token), and every "header not set" alert on that URL is about the challenge.
- CSP and anti-clickjacking protect HTML documents; robots.txt, sitemap.xml, scripts and images
  don't need them.
- When the headers check of the same scan saw the header on that URL (HSTS: anywhere on the host,
  as browsers apply it host-wide), ZAP's "not set" is about another response, most often a
  challenge page, and the headers check already reports the header's real state.
- Low-value passive alerts (see _low_value): a wildcard CORS answer without credentials on a public
  or static response, "CSP directive not defined" when form-action and frame-ancestors are set,
  cache notices on public cacheable pages (ZAP's own cache-control evidence counts), "suspicious
  comments" in minified or hashed JS (Vite's base64 hashes too), a "timestamp" that is the
  server's clock (every response's Date header tells it) or sits in a platform header or a static
  file, and two notes about how the site is built, never a hole: "Modern Web Application" and
  "User Agent Fuzzer".
Instances whose parameter is a block header (the firewall's token, not the app's) are dropped
from every alert.

Uses: core.host_block. Used by: worker.jobs.zap.
"""

import re
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from core.host_block import HostBlock, detect_block

# ZAP passive rules that report a missing response header -> how to tell the header is there.
# Ids from https://www.zaproxy.org/docs/alerts/ (10038, 10020, 10035, 10021).
CSP, XFO, HSTS, XCTO = (
    "content-security-policy",
    "x-frame-options",
    "strict-transport-security",
    "x-content-type-options",
)
HEADER_RULES = {"10038": CSP, "10020": XFO, "10035": HSTS, "10021": XCTO}
HTML_ONLY = {"10038", "10020"}  # only an HTML document needs these
# Each rule also raises other alerts (10035 "max-age zero", 10020 "multiple headers"...): only
# the "missing" one is checked against the headers check.
MISSING = re.compile(r"not set|missing", re.IGNORECASE)
NON_HTML = re.compile(
    r"\.(txt|xml|json|js|mjs|css|map|png|jpe?g|gif|webp|avif|ico|bmp|woff2?|ttf|otf|eot|pdf|"
    r"zip|gz|mp3|mp4|webm|wasm|webmanifest)$",
    re.IGNORECASE,
)
# Headers only a firewall's block or challenge response carries (core.host_block).
BLOCK_HEADERS = (
    "x-vercel-challenge-token",
    "x-vercel-mitigated",
    "cf-mitigated",
    "x-amzn-waf-action",
    "x-sucuri-block",
)


# Passive alerts that say nothing useful about a public page that is cached on purpose.
CACHE_NOISE = {"10050", "10015"}  # retrieved from cache, re-examine cache-control
# How the site is built, not a hole: "Modern Web Application" (ZAP's hint to use its Ajax spider)
# and "User Agent Fuzzer" (the answer differs per browser name: a mobile page, a bot challenge).
NOT_A_HOLE = {"10109", "10104"}
CORS_WILDCARD, CSP_NOFALLBACK, SUSPICIOUS_COMMENTS = "10098", "10055", "10027"
TIMESTAMP = "10096"
_WILDCARD = re.compile(r"access-control-allow-origin\s*:\s*\*\s*$", re.IGNORECASE)
_MINIFIED_JS = re.compile(
    r"(\.min\.m?js$|/_next/static/|/static/chunks/|[-.][0-9a-f]{8,}(\.[a-z0-9]+)?\.m?js$)",
    re.IGNORECASE,
)
# Vite and Rollup name a chunk name-<8 base64url characters>.js (index-CCcw2nCM.js); at least one
# capital or digit, so a hand-written my-settings.js is not taken for one.
_HASHED_JS = re.compile(r"-(?=[A-Za-z0-9_-]{0,7}[A-Z0-9])[A-Za-z0-9_-]{8}\.m?js$")
# Static files beyond NON_HTML (an SVG may hold a script, so header rules keep checking it).
_STATIC = re.compile(r"\.svgz?$", re.IGNORECASE)
# Headers a hosting platform adds to every answer: a number in them is the platform's.
PLATFORM_HEADERS = ("x-vercel-id", "cf-ray", "x-amz-cf-id", "x-served-by", "x-timer", "x-cache")
CLOCK_SLACK = 2 * 86400  # a "timestamp" this close to now is the server's clock


def _public_cacheable(headers: dict[str, str] | None, path: str) -> bool:
    """A static file, or a page whose headers say anyone may cache it (public, s-maxage, a CDN
    hit, a prerendered page). Unknown headers on a page path: not assumed."""
    if NON_HTML.search(path) or _STATIC.search(path):
        return True
    if not headers:
        return False
    cache = headers.get("cache-control", "").lower()
    if "no-store" in cache or "private" in cache:
        return False
    return bool(
        "public" in cache
        or "s-maxage" in cache
        or headers.get("x-vercel-cache", "").upper() in ("HIT", "PRERENDER", "STALE")
        or headers.get("x-nextjs-prerender")
        or headers.get("cf-cache-status", "").upper() == "HIT"
    )


def _low_value(
    pid: str, name: str, inst: dict[str, Any], url: str, headers: dict[str, str] | None
) -> bool:
    """Alerts true on paper but not worth a finding here. Never drops anything that points at
    a user's data: a credentialed wildcard CORS answer, a CSP without its form-action/frame-
    ancestors, or an uncached private page all stay."""
    path = urlsplit(url).path
    evidence = str(inst.get("evidence") or "")
    param = str(inst.get("param") or "").lower()
    if pid in NOT_A_HOLE:
        return True
    if pid == TIMESTAMP:
        return _not_the_apps_time(evidence, param, path)
    if pid == CORS_WILDCARD:
        # ACAO: * can't be used with cookies (browsers refuse it), so on a public page it exposes
        # nothing a visitor couldn't fetch anyway.
        credentials = (headers or {}).get("access-control-allow-credentials", "").lower()
        return (
            bool(_WILDCARD.search(evidence.strip()))
            and credentials != "true"
            and _public_cacheable(headers, path)
        )
    if pid == CSP_NOFALLBACK and "no fallback" in name.lower():
        policy = (evidence or (headers or {}).get(CSP, "")).lower()
        return "form-action" in policy and "frame-ancestors" in policy
    if pid in CACHE_NOISE:
        if not headers and param == "cache-control":
            headers = {"cache-control": evidence}  # ZAP quotes the header it read
        return _public_cacheable(headers, path)
    if pid == SUSPICIOUS_COMMENTS:
        return bool(_MINIFIED_JS.search(path) or _HASHED_JS.search(path))
    return False


def _not_the_apps_time(evidence: str, param: str, path: str, now: float | None = None) -> bool:
    """A "Timestamp Disclosure" that discloses nothing: in a header the hosting platform adds,
    in a static file (a number in a bundle), or the server's own clock, which the Date header of
    every response tells anyway. An old or far-off date in the app's own answer stays."""
    if param in PLATFORM_HEADERS or NON_HTML.search(path) or _STATIC.search(path):
        return True
    digits = re.sub(r"\D", "", evidence)
    if not digits:
        return False
    value = int(digits[:10]) if len(digits) >= 10 else int(digits)
    return abs(value - (time.time() if now is None else now)) < CLOCK_SLACK


@dataclass
class Cleaned:
    report: dict[str, Any]
    dropped: dict[str, int] = field(default_factory=dict)  # plugin id -> instances dropped
    block: HostBlock | None = None  # the firewall that challenged ZAP, when one did
    challenged: list[str] = field(default_factory=list)  # URLs ZAP got a block page for


def norm_url(url: str) -> str:
    """scheme://host/path?query, lower-case scheme and host, "/" for an empty path, no fragment:
    ZAP lists https://site and https://site/ apart, but they are the same request."""
    p = urlsplit(url or "")
    path = p.path or "/"
    return f"{p.scheme.lower()}://{p.netloc.lower()}{path}" + (f"?{p.query}" if p.query else "")


def _block_header(inst: dict[str, Any]) -> str:
    param = str(inst.get("param") or "").lower()
    if param in BLOCK_HEADERS:
        return param
    evidence = str(inst.get("evidence") or "").lower()
    return next((h for h in BLOCK_HEADERS if h in evidence), "")


def _seen(pages: list[dict[str, Any]]) -> tuple[dict[str, dict[str, str]], set[str]]:
    """The headers check's pages: headers per URL, and the hosts that sent HSTS."""
    by_url: dict[str, dict[str, str]] = {}
    hsts_hosts: set[str] = set()
    for page in pages:
        headers = {str(k).lower(): str(v) for k, v in (page.get("headers") or {}).items()}
        final = str(page.get("final_url") or page.get("url") or "")
        urls = [final] if page.get("redirects") else [final, str(page.get("url") or "")]
        for u in urls:
            if u:
                by_url[norm_url(u)] = headers
        if HSTS in headers:
            hsts_hosts.add(urlsplit(final).netloc.lower())
    return by_url, hsts_hosts


def _present(pid: str, url: str, by_url: dict[str, dict[str, str]], hsts_hosts: set[str]) -> bool:
    """Whether the headers check saw the header this rule says is missing."""
    header = HEADER_RULES[pid]
    if header == HSTS:
        return urlsplit(url).netloc in hsts_hosts
    seen = by_url.get(url)
    if seen is None:
        return False
    if header == XFO:
        return XFO in seen or "frame-ancestors" in seen.get(CSP, "").lower()
    return header in seen


def clean(report: dict[str, Any], pages: list[dict[str, Any]] | None = None) -> Cleaned:
    """A copy of the report without the instances above; an alert left with none is dropped.
    pages: the same scan's headers check pages (url, final_url, redirects, headers), if it ran."""
    by_url, hsts_hosts = _seen(pages or [])
    sites = report.get("site") or []
    alerts = [a for s in sites for a in s.get("alerts") or []]
    challenged: dict[str, None] = {}
    block: HostBlock | None = None
    for alert in alerts:
        for inst in alert.get("instances") or []:
            if header := _block_header(inst):
                challenged.setdefault(norm_url(str(inst.get("uri") or "")), None)
                hit = detect_block(403, {header: "challenge"})
                if block is None and hit is not None:
                    block = HostBlock(hit.vendor, hit.kind, f"{header} on ZAP's responses")
    out = Cleaned(report={**report, "site": []}, block=block, challenged=list(challenged))
    for site in sites:
        kept_alerts = []
        for alert in site.get("alerts") or []:
            pid = str(alert.get("pluginid", ""))
            name = str(alert.get("name") or alert.get("alert") or "")
            header_rule = pid in HEADER_RULES and bool(MISSING.search(name))
            instances = alert.get("instances") or []
            kept = []
            for inst in instances:
                url = norm_url(str(inst.get("uri") or ""))
                drop = str(inst.get("param") or "").lower() in BLOCK_HEADERS
                if header_rule and not drop:
                    drop = (
                        (pid in HTML_ONLY and bool(NON_HTML.search(urlsplit(url).path)))
                        or url in challenged
                        or _present(pid, url, by_url, hsts_hosts)
                    )
                drop = drop or _low_value(pid, name, inst, url, by_url.get(url))
                if drop:
                    out.dropped[pid] = out.dropped.get(pid, 0) + 1
                else:
                    kept.append(inst)
            if instances and not kept:
                continue
            kept_alerts.append({**alert, "instances": kept, "count": str(len(kept))})
        out.report["site"].append({**site, "alerts": kept_alerts})
    return out
