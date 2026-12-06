"""Tests for the headers check: pure analysis plus a run against the fake test site.

Uses: worker.jobs.security.headers, tests.site. Used by: pytest.
"""

from core.findings import Severity
from worker.jobs.security.headers import analyse, observatory_finding


def _ids(findings: list) -> set[str]:
    return {f.check_id for f in findings}


def test_observatory_finding_grades() -> None:
    assert observatory_finding("A+", 115, "u", "x.example").severity is Severity.ok
    assert observatory_finding("C", 50, "u", "x.example").severity is Severity.info
    assert observatory_finding("F", 0, "u", "x.example").severity is Severity.medium
    assert observatory_finding(None, None, None, "x.example") is None  # no grade yet → skipped
    f = observatory_finding("A", 100, "https://report", "x.example")
    assert f.check_id == "headers.observatory" and f.evidence["grade"] == "A"


def test_bad_https_page() -> None:
    out = analyse(
        "https://x.example/",
        200,
        {"server": "nginx/1.18.0", "content-type": "text/html", "x-powered-by": "PHP/7.2"},
        final_url="https://x.example/",
        redirects=["http://x.example/", "https://x.example"],
        body_size=5000,
    )
    ids = _ids(out)
    assert {
        "headers.hsts_missing",
        "headers.csp_missing",
        "headers.clickjacking",
        "headers.nosniff_missing",
        "headers.referrer_policy_missing",
        "headers.permissions_policy_missing",
        "headers.version_leak",
        "headers.redirect_chain",
        "headers.no_compression",
    } <= ids
    hsts = next(f for f in out if f.check_id == "headers.hsts_missing")
    assert hsts.severity == "critical" and "Nginx (detected)" in hsts.fix


def test_good_page_has_no_findings() -> None:
    out = analyse(
        "https://x.example/",
        200,
        {
            "strict-transport-security": "max-age=31536000",
            "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
            "x-content-type-options": "nosniff",
            "referrer-policy": "no-referrer",
            "permissions-policy": "camera=()",
            "content-type": "text/html",
            "content-encoding": "br",
            "server": "cloudflare",
        },
        final_url="https://x.example/",
        redirects=[],
        body_size=5000,
    )
    assert out == []


def test_plain_http_is_critical() -> None:
    out = analyse(
        "http://x.example/", 200, {}, final_url="http://x.example/", redirects=[], body_size=10
    )
    assert "headers.no_https" in _ids(out)
