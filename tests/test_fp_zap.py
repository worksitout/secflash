"""ZAP passive alerts that are noise on public, cacheable or static responses are dropped; the same
alerts stay when the response is private, credentialed or the policy really lacks a directive.

Uses: worker.jobs.zap_filter. Used by: pytest.
"""

from typing import Any

from worker.jobs.zap_filter import clean

SITE = "https://shop.example"


def _report(*alerts: tuple[str, str, list[dict[str, Any]]]) -> dict[str, Any]:
    return {
        "site": [
            {
                "alerts": [
                    {"pluginid": p, "name": n, "instances": i, "riskcode": "1"}
                    for p, n, i in alerts
                ]
            }
        ]
    }


def _kept(report: dict[str, Any], pages: list[dict[str, Any]] | None = None) -> dict[str, int]:
    out = clean(report, pages).report
    return {a["pluginid"]: len(a["instances"]) for s in out["site"] for a in s["alerts"]}


def _page(url: str, **headers: str) -> dict[str, Any]:
    return {"url": url, "final_url": url, "redirects": [], "headers": headers}


def _i(uri: str, evidence: str = "") -> dict[str, Any]:
    return {"uri": uri, "param": "", "evidence": evidence}


WILD = "Access-Control-Allow-Origin: *"


def test_wildcard_cors_on_static_or_public_pages_goes() -> None:
    rep = _report(
        (
            "10098",
            "Cross-Domain Misconfiguration",
            [_i(SITE + "/app.js", WILD), _i(SITE + "/", WILD)],
        )
    )
    page = _page(SITE + "/", **{"cache-control": "public, s-maxage=3600"})
    assert _kept(rep, [page]) == {}  # static file, and a public cached page
    private = _page(SITE + "/", **{"cache-control": "private, no-store"})
    assert _kept(rep, [private]) == {"10098": 1}  # only the static asset went
    creds = _page(
        SITE + "/", **{"cache-control": "public", "access-control-allow-credentials": "true"}
    )
    assert _kept(rep, [creds]) == {"10098": 1}
    unknown = _report(("10098", "Cross-Domain Misconfiguration", [_i(SITE + "/api/me", WILD)]))
    assert _kept(unknown) == {"10098": 1}  # a dynamic path with unknown headers stays


def test_csp_missing_directive_notice_needs_form_action_and_frame_ancestors() -> None:
    name = "CSP: Failure to Define Directive with No Fallback"
    full = "default-src 'self'; form-action 'self'; frame-ancestors 'none'"
    part = "default-src 'self'; frame-ancestors 'none'"
    assert _kept(_report(("10055", name, [_i(SITE + "/", full)]))) == {}
    assert _kept(_report(("10055", name, [_i(SITE + "/", part)]))) == {"10055": 1}
    wildcard = _report(("10055", "CSP: Wildcard Directive", [_i(SITE + "/", full)]))
    assert _kept(wildcard) == {"10055": 1}  # other CSP alerts are untouched


def test_cache_notes_and_minified_comments() -> None:
    page = _page(SITE + "/", **{"x-vercel-cache": "PRERENDER"})
    rep = _report(
        ("10109", "Modern Web Application", [_i(SITE + "/")]),
        ("10050", "Retrieved from Cache", [_i(SITE + "/")]),
        ("10015", "Re-examine Cache-control Directives", [_i(SITE + "/"), _i(SITE + "/account")]),
        (
            "10027",
            "Information Disclosure - Suspicious Comments",
            [_i(SITE + "/_next/static/chunks/main-1a2b3c4d.js"), _i(SITE + "/src/app.js")],
        ),
    )
    assert _kept(rep, [page]) == {"10015": 1, "10027": 1}  # /account has unknown headers: kept


def test_noise_from_the_secflash_dev_scan_goes() -> None:
    """Scan 146 (secflash.dev, a static site on Vercel): logos as SVG, Vite chunk names, ZAP's own
    cache-control evidence on a page the headers check didn't fetch, and two notes about how the
    site is built."""
    svg = SITE + "/assets/brand/logo.svg"
    rep = _report(
        ("10098", "Cross-Domain Misconfiguration", [_i(svg, WILD)]),
        ("10050", "Retrieved from Cache", [_i(svg, "Age: 72903")]),
        (
            "10015",
            "Re-examine Cache-control Directives",
            [{"uri": SITE + "/demo", "param": "cache-control", "evidence": "public, max-age=0"}],
        ),
        (
            "10027",
            "Information Disclosure - Suspicious Comments",
            [_i(SITE + "/demo/assets/AddAppForm-CAho-KxL.js", "admin")],
        ),
        ("10109", "Modern Web Application", [_i(SITE + "/account")]),
        ("10104", "User Agent Fuzzer", [_i(SITE + "/")]),
    )
    assert _kept(rep) == {}


def test_the_dangerous_twins_of_that_noise_stay() -> None:
    private = {"uri": SITE + "/account", "param": "cache-control", "evidence": "private, max-age=0"}
    rep = _report(
        ("10015", "Re-examine Cache-control Directives", [private]),
        # A hand-written file name is not a build hash.
        ("10027", "Information Disclosure - Suspicious Comments", [_i(SITE + "/my-settings.js")]),
        # Wildcard CORS on a dynamic path with unknown headers.
        ("10098", "Cross-Domain Misconfiguration", [_i(SITE + "/api/me", WILD)]),
    )
    assert _kept(rep) == {"10015": 1, "10027": 1, "10098": 1}


def test_a_timestamp_that_is_the_clock_or_the_platforms_goes() -> None:
    from worker.jobs.zap_filter import _not_the_apps_time

    now = 1_796_313_600.0
    assert _not_the_apps_time("1796313590", "", "/", now)  # the server's clock: the Date header
    assert _not_the_apps_time("1796313590173", "", "/", now)  # the same in milliseconds
    assert _not_the_apps_time("1500000000", "x-vercel-id", "/", now)  # the platform's header
    assert _not_the_apps_time("1735150580", "", "/assets/Logo-Bqa1XDF5.js", now)  # in a bundle
    # A date far from now in the app's own page stays: it may be a record's creation time.
    assert not _not_the_apps_time("1500000000", "", "/account", now)
    assert not _not_the_apps_time("", "", "/account", now)
