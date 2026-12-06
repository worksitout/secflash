"""Headers check: HTTPS and HSTS, CSP, clickjacking, nosniff, referrer and permissions
policies, version leaks, http→https redirect, redirect chains and compression. The policies found
are graded by Google's CSP Evaluator (csp_grade), and the domain is looked up on the browsers'
HTTPS-only list (hsts_preload).

Fetches each key page once through the SSRF guard; analyse() is pure for tests. A page the host's
firewall answered (core.host_block) isn't judged, and the block is noted on the scan.
Uses: core.targets.guarded_client, core.host_block, core.findings, worker.jobs (save,
host_blocks, security.csp_grade, security.hsts_preload). Used by: worker.jobs, oneshot.checks
(look_at, check_http_redirect).
"""

import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import httpx

from core.findings import Category, FindingIn, Severity
from core.host_block import HostBlock, detect_block
from core.scope import split_by_scope
from core.targets import TargetBlocked, get_capped, guarded_client
from worker.jobs.app_header import header_for
from worker.jobs.base import JobContext, JobSkipped, site_of
from worker.jobs.host_blocks import note_block
from worker.jobs.save import save
from worker.jobs.security import csp_grade, hsts_preload

SOURCE = "headers"
_HSTS = "max-age=31536000; includeSubDomains"
HSTS_MIN_SECONDS = 180 * 86400
# Read at most this much of a page body (enough to judge compression; a huge page can't OOM us).
MAX_PAGE_BYTES = 20_000_000
OBSERVATORY_URL = "https://observatory-api.mdn.mozilla.net/api/v2/scan"


def _observatory_severity(grade: str) -> Severity:
    g = grade.upper()
    if g.startswith(("A", "B")):
        return Severity.ok
    if g.startswith(("C", "D")):
        return Severity.info
    return Severity.medium  # E, F


def observatory_finding(
    grade: str | None, score: Any, report: str | None, host: str
) -> FindingIn | None:
    """Mozilla HTTP Observatory's overall grade for the host's headers/policies. None when the scan
    hasn't produced a grade yet (returned so the check just skips it)."""
    if not grade:
        return None
    sev = _observatory_severity(grade)
    return _sec(
        "observatory",
        sev,
        f"Mozilla Observatory grade: {grade}",
        host,
        (
            "Mozilla's HTTP Observatory scores the app's security headers and policies"
            + ("." if sev is Severity.ok else " below a B. The findings above are the gaps.")
        ),
        {"grade": grade, "score": score, "report": report},
        (
            "A passing grade — nothing to do."
            if sev is Severity.ok
            else "Fix the missing headers above, then rescan."
        ),
    )


def fetch_observatory(host: str) -> FindingIn | None:
    """Run a Mozilla HTTP Observatory scan for the host (free, no key). Observatory is a public
    service scanning the owner's own site; fails soft to None."""
    try:
        r = httpx.post(
            OBSERVATORY_URL, params={"host": host}, timeout=25, headers={"User-Agent": "SecFlash"}
        )
        r.raise_for_status()
        j = r.json()
        return observatory_finding(j.get("grade"), j.get("score"), j.get("details_url"), host)
    except (httpx.HTTPError, ValueError):
        return None


def _fix(server: str, nginx: str, apache: str, caddy: str, generic: str) -> str:
    s = server.lower()
    if "nginx" in s:
        return f"Nginx (detected), in the server block:\n{nginx}"
    if "apache" in s:
        return f"Apache (detected), in the app config or .htaccess:\n{apache}"
    if "caddy" in s:
        return f"Caddy (detected), in the app block:\n{caddy}"
    if "cloudflare" in s:
        return (
            "Cloudflare (detected): add it as a response header with a Transform Rule, "
            f"or on the origin server.\n{generic}"
        )
    return generic


def _sec(
    check: str,
    sev: Severity,
    title: str,
    url: str,
    summary: str,
    ev: dict[str, Any],
    fix: str,
    cat: Category = Category.security,
) -> FindingIn:
    return FindingIn(
        check_id=f"headers.{check}",
        category=cat,
        severity=sev,
        title=title,
        location=url,
        summary=summary,
        evidence=ev,
        fix=fix,
    )


def analyse(
    url: str,
    status: int,
    headers: dict[str, str],
    *,
    final_url: str,
    redirects: list[str],
    body_size: int,
) -> list[FindingIn]:
    """Findings for one fetched page. headers must have lower-case names."""
    h = headers
    server = h.get("server", "")
    out: list[FindingIn] = []
    is_https = final_url.startswith("https://")
    ev_base = {"status": status, "final_url": final_url}

    if not is_https:
        out.append(
            _sec(
                "no_https",
                Severity.critical,
                "Page is not served over HTTPS",
                url,
                "Visitors' traffic to this page can be read and changed on the way.",
                ev_base,
                "Get a certificate (Let's Encrypt is free) and redirect http to https.",
            )
        )
    else:
        hsts = h.get("strict-transport-security")
        if not hsts:
            out.append(
                _sec(
                    "hsts_missing",
                    Severity.critical,
                    "Missing HSTS header",
                    url,
                    "Browsers aren't told to always use HTTPS for this app, so a first visit "
                    "can be pushed onto plain http. It also costs a redirect hop.",
                    {**ev_base, "header": "strict-transport-security: missing"},
                    _fix(
                        server,
                        f'add_header Strict-Transport-Security "{_HSTS}" always;',
                        f'Header always set Strict-Transport-Security "{_HSTS}"',
                        f'header Strict-Transport-Security "{_HSTS}"',
                        f"Send: Strict-Transport-Security: {_HSTS}",
                    ),
                )
            )
        else:
            m = re.search(r"max-age\s*=\s*\"?(\d+)", hsts, re.I)
            age = int(m.group(1)) if m else 0
            if age < HSTS_MIN_SECONDS:
                out.append(
                    _sec(
                        "hsts_short",
                        Severity.info,
                        "HSTS max-age is short",
                        url,
                        "The HTTPS-only rule expires quickly. Six months or more is usual.",
                        {**ev_base, "header": f"strict-transport-security: {hsts}"},
                        "Raise max-age to 31536000 (one year).",
                    )
                )

    csp = h.get("content-security-policy", "")
    if not csp:
        out.append(
            _sec(
                "csp_missing",
                Severity.medium,
                "Missing Content Security Policy",
                url,
                "Without a CSP, any injected script runs with full access to the page, "
                "including forms and cookies.",
                {**ev_base, "header": "content-security-policy: missing"},
                "Start in report-only mode to see what breaks: "
                "Content-Security-Policy-Report-Only: default-src 'self'; then tighten and switch.",
            )
        )
    elif re.search(r"script-src[^;]*'unsafe-inline'", csp) or (
        "script-src" not in csp and re.search(r"default-src[^;]*'unsafe-inline'", csp)
    ):
        out.append(
            _sec(
                "csp_unsafe_inline",
                Severity.info,
                "CSP allows inline scripts",
                url,
                "'unsafe-inline' in script-src takes away most of what a CSP protects against.",
                {**ev_base, "header": f"content-security-policy: {csp[:500]}"},
                "Move inline scripts to files, or use nonces or hashes instead of 'unsafe-inline'.",
            )
        )

    if "frame-ancestors" not in csp and not h.get("x-frame-options"):
        out.append(
            _sec(
                "clickjacking",
                Severity.medium,
                "Page can be framed by other apps",
                url,
                "Another app can load this page in a hidden frame and trick visitors into "
                "clicking it (clickjacking).",
                {**ev_base, "header": "x-frame-options and csp frame-ancestors: missing"},
                "Add frame-ancestors 'self' to the CSP (or X-Frame-Options: SAMEORIGIN).",
            )
        )

    if h.get("x-content-type-options", "").lower() != "nosniff":
        out.append(
            _sec(
                "nosniff_missing",
                Severity.medium,
                "Missing X-Content-Type-Options",
                url,
                "Browsers may guess file types, which lets some uploads run as scripts.",
                {**ev_base, "header": "x-content-type-options: missing"},
                _fix(
                    server,
                    "add_header X-Content-Type-Options nosniff always;",
                    "Header always set X-Content-Type-Options nosniff",
                    "header X-Content-Type-Options nosniff",
                    "Send: X-Content-Type-Options: nosniff",
                ),
            )
        )

    if not h.get("referrer-policy"):
        out.append(
            _sec(
                "referrer_policy_missing",
                Severity.info,
                "Missing Referrer-Policy",
                url,
                "Full page addresses (with any IDs or tokens in them) may be sent to other apps.",
                {**ev_base, "header": "referrer-policy: missing"},
                "Send: Referrer-Policy: strict-origin-when-cross-origin",
            )
        )

    if not h.get("permissions-policy"):
        out.append(
            _sec(
                "permissions_policy_missing",
                Severity.info,
                "Missing Permissions-Policy",
                url,
                "Scripts on the page (including third-party ones) may ask for camera, microphone "
                "or location.",
                {**ev_base, "header": "permissions-policy: missing"},
                "Send: Permissions-Policy: camera=(), microphone=(), geolocation=()",
            )
        )

    leaks = {k: h[k] for k in ("server", "x-powered-by", "x-aspnet-version") if k in h}
    leaks = {k: v for k, v in leaks.items() if re.search(r"\d", v)}
    if leaks:
        out.append(
            _sec(
                "version_leak",
                Severity.info,
                "Server software versions are public",
                url,
                "Exact versions make it easy to look up known holes for this server.",
                {**ev_base, "headers": leaks},
                "Hide versions: server_tokens off; (Nginx), ServerTokens Prod (Apache), "
                "expose_php = Off (PHP).",
            )
        )

    if len(redirects) > 1:
        out.append(
            _sec(
                "redirect_chain",
                Severity.info,
                f"{len(redirects)} redirects before the page",
                url,
                "Each redirect hop costs a round trip before anything loads.",
                {**ev_base, "chain": redirects + [final_url]},
                "Link and redirect straight to the final address.",
                cat=Category.speed,
            )
        )

    enc = h.get("content-encoding", "").lower()
    ctype = h.get("content-type", "")
    if (
        body_size > 1024
        and "text/html" in ctype
        and not any(e in enc for e in ("gzip", "br", "zstd"))
    ):
        out.append(
            _sec(
                "no_compression",
                Severity.medium,
                "HTML is sent uncompressed",
                url,
                "Compression usually cuts HTML size by 70% or more.",
                {**ev_base, "content_encoding": enc or "none", "bytes": body_size},
                _fix(
                    server,
                    "gzip on; gzip_types text/html text/css application/javascript;",
                    "AddOutputFilterByType DEFLATE text/html text/css application/javascript",
                    "encode zstd gzip",
                    "Turn on gzip or brotli for text responses.",
                ),
                cat=Category.speed,
            )
        )
    return out


def check_http_redirect(client: httpx.Client, https_url: str) -> FindingIn | None:
    """For an https app, plain http should redirect to https."""
    parts = urlsplit(https_url)
    http_url = urlunsplit(("http", parts.hostname or "", parts.path or "/", "", ""))
    try:
        r = client.get(http_url)
    except (httpx.HTTPError, TargetBlocked):
        return None  # nothing listening on port 80 is fine
    if str(r.url).startswith("https://"):
        return None
    return _sec(
        "no_https_redirect",
        Severity.medium,
        "Plain http doesn't redirect to https",
        http_url,
        "Visitors who type the address without https stay on an unencrypted page.",
        {"status": r.status_code, "final_url": str(r.url)},
        "Redirect every http request to https with a 301.",
    )


@dataclass(frozen=True)
class PageLook:
    """One fetched page: its findings and the facts kept about it, or the host's firewall block
    that answered in its place (then there is nothing to judge)."""

    findings: list[FindingIn]
    page: dict[str, Any]
    block: HostBlock | None = None


def look_at(client: httpx.Client, url: str) -> PageLook:
    """Fetch one page and judge its headers. Raises httpx.HTTPError or TargetBlocked."""
    r, body = get_capped(client, url, MAX_PAGE_BYTES, headers={"Accept-Encoding": "gzip, br"})
    block = detect_block(r.status_code, r.headers, body)
    if block is not None:
        return PageLook([], {}, block)
    headers = {k.lower(): v for k, v in r.headers.items()}
    redirects = [str(x.url) for x in r.history]
    found = analyse(
        url,
        r.status_code,
        headers,
        final_url=str(r.url),
        redirects=redirects,
        body_size=len(body),
    )
    page = {
        "url": url,
        "status": r.status_code,
        "final_url": str(r.url),
        "redirects": redirects,
        "headers": {k: v for k, v in headers.items() if k != "set-cookie"},
    }
    return PageLook(found, page)


def run_headers(ctx: JobContext) -> None:
    app = ctx.app
    app_url, app_host = site_of(app)
    findings: list[FindingIn] = []
    pages: list[dict[str, Any]] = []
    errors: list[str] = []
    failed: list[str] = []
    blocked: list[str] = []  # pages the host's firewall answered instead of the app
    urls, out_of_scope = split_by_scope(
        [p.url for p in app.pages] or [app_url + "/"], app.scope_include, app.scope_exclude
    )
    if not urls:
        raise JobSkipped("every key page is outside the scan scope")
    with guarded_client(app.allowed_ports, timeout=20, scoped_header=header_for(app)) as client:
        for url in urls:
            try:
                look = look_at(client, url)
            except TargetBlocked as exc:
                raise JobSkipped(f"blocked by the SSRF guard: {exc}") from exc
            except httpx.HTTPError as exc:
                errors.append(f"{url}: {type(exc).__name__}: {exc}")
                failed.append(url)
                continue
            if look.block is not None:
                # The host's firewall answered, not the app: its headers aren't the app's.
                note_block(ctx, look.block, SOURCE)
                errors.append(f"{url}: blocked by the host ({look.block.evidence})")
                failed.append(url)
                blocked.append(url)
                continue
            findings += look.findings
            pages.append(look.page)
        if app_url.startswith("https://") and pages:
            extra = check_http_redirect(client, app_url + "/")
            if extra:
                findings.append(extra)
    if not pages and not blocked:
        raise RuntimeError("no page could be fetched: " + "; ".join(errors))
    graded = fetch_observatory(app_host) if pages else None  # the host's header grade
    if graded:
        findings.append(graded)
    # The policies found, graded on the box; the HTTPS-only list read from the image.
    findings, csp_ran = csp_grade.grade(findings, pages)
    preload = _preload(app_url, app_host, pages)
    if preload is not None:
        findings += preload
    unchecked = [] if graded else ["headers.observatory"]
    unchecked += [] if csp_ran else list(csp_grade.GRADED)
    unchecked += [] if preload is not None else [hsts_preload.CHECK_ID]
    save(
        ctx,
        SOURCE,
        findings,
        {"pages": pages, "errors": errors, "blocked_pages": blocked},
        # Pages taken out of scope weren't looked at: their issues stay as they were.
        unchecked_pages=failed + out_of_scope,
        # No grade this time (Observatory down or still scanning, no CSP Evaluator, no
        # preload list): keep what we knew.
        unchecked_checks=unchecked,
        # Every page was a block page: nothing was really checked, so nothing is fixed.
        keep_open=(lambda _f: True) if not pages else None,
    )


def _preload(app_url: str, host: str, pages: list[dict[str, Any]]) -> list[FindingIn] | None:
    """The HTTPS-only list finding for an https app whose first page sent HSTS: [] when the
    list covers the host or there is nothing to judge, None when the list isn't installed."""
    path = hsts_preload.list_path()
    if path is None:
        return None
    first = next((p for p in pages if str(p.get("final_url", "")).startswith("https://")), None)
    if not app_url.startswith("https://") or first is None:
        return []
    found = hsts_preload.finding(host, first["headers"].get("strict-transport-security", ""), path)
    return [found] if found else []
