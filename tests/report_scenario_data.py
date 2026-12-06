"""What the report scenarios find: the findings, speed runs and speed result each scenario's
checks report, shaped like the worker's (tests/report_scenarios.py builds the scans from them).
Uses: app.models, core.findings. Used by: tests/report_scenarios.py.
"""

from typing import Any

from sqlalchemy.orm import Session

from app.models import App, Scan, SpeedRun
from core.findings import Category, FindingIn, Severity

URL = "https://example.com"
C, M, INFO, OK = Severity.critical, Severity.medium, Severity.info, Severity.ok


def F(  # noqa: N802 (reads like a table row)
    check: str,
    sev: Severity,
    title: str,
    loc: str = URL + "/",
    summary: str = "",
    cat: Category = Category.security,
    fix: str = "",
    **ev: Any,
) -> FindingIn:
    return FindingIn(
        check_id=check,
        category=cat,
        severity=sev,
        title=title,
        location=loc,
        summary=summary or title + ".",
        evidence=ev,
        fix=fix,
    )


def speed_runs(db: Session, app: App, scan: Scan, mobile: int, desktop: int | None) -> None:
    passed = {
        "performance": ["Avoids enormous network payloads", "Minimizes main-thread work"],
        "accessibility": [
            "Image elements have [alt] attributes",
            "<html> element has a [lang] attribute",
            "Heading elements appear in a sequentially-descending order",
        ],
        "best-practices": [
            "Uses HTTPS",
            "Avoids deprecated APIs",
            "Displays images with correct aspect ratio",
        ],
    }
    for strategy, score in (("mobile", mobile), ("desktop", desktop)):
        if score is None:
            continue
        db.add(
            SpeedRun(
                app_id=app.id,
                scan_id=scan.id,
                page_url=app.url + "/",
                strategy=strategy,
                score=score,
                lcp_ms=3100 if strategy == "mobile" and score < 90 else 1100,
                fcp_ms=1200,
                tbt_ms=90 if strategy == "mobile" else 0,
                cls=0.02,
                si_ms=2100,
                total_bytes=1_900_000,
                details={
                    "category_scores": {
                        "performance": score,
                        "accessibility": 88,
                        "best-practices": 96 if strategy == "mobile" else 100,
                    },
                    "passed_audits": passed,
                },
            )
        )


SPEED_DATA = {
    "strategies": ["mobile", "desktop"],
    "categories": ["performance", "accessibility", "best-practices"],
    "crux_by_device": {"mobile": {"origin": None}, "desktop": {"origin": None}},
    "errors": [],
}


def speed_findings(both: bool = True) -> list[FindingIn]:
    devs = ["mobile", "desktop"] if both else ["mobile"]
    return [
        F(
            "speed.lcp",
            M,
            "Largest Contentful Paint is 3.1 s (lab, mobile)",
            summary="On a mid-range phone, the biggest element (the hero image) appears after "
            "3.1 s. Google calls 2.5 s or less good.",
            cat=Category.speed,
            value=3100,
            good=2500,
            devices=["mobile"],
        ),
        F(
            "speed.a11y.button-name",
            M,
            "Buttons do not have an accessible name",
            summary="Two icon-only buttons (menu and close) have no text or aria-label, so screen "
            "readers announce them as just “button”.",
            cat=Category.speed,
            items=['<button class="nav-toggle">', '<button class="nav-close">'],
            devices=devs,
        ),
        F(
            "speed.a11y.color-contrast",
            INFO,
            "Background and foreground colors do not have a sufficient contrast ratio",
            summary="Footer text is #8a8a8a on white: 3.4:1, under the 4.5:1 small text needs.",
            cat=Category.speed,
            devices=["mobile"],
        ),
        F(
            "speed.bp.errors-in-console",
            INFO,
            "Browser errors were logged to the console",
            summary="The page logs one error while loading.",
            cat=Category.speed,
            items=["Failed to load resource: /api/flags 404"],
            devices=["mobile"],
        ),
    ]


def headers_findings() -> list[FindingIn]:
    return [
        F(
            "headers.csp_unsafe_inline",
            M,
            "Content security policy allows scripts from any source",
            loc=URL + "/",
            summary="Your CSP has a wildcard (*) in script-src, so a script from any website is "
            "allowed to run on your pages.",
            header="default-src 'self'; script-src 'self' 'unsafe-inline' *; img-src * data:",
        ),
        F(
            "headers.nosniff_missing",
            INFO,
            "X-Content-Type-Options header missing on some files",
            loc=URL + "/_next/static/media/logo.4f2a.svg",
            summary="Three static files are served without X-Content-Type-Options: nosniff.",
        ),
        F("headers.observatory", OK, "Mozilla Observatory grade: B+"),
    ]


def email_findings() -> list[FindingIn]:
    return [
        F(
            "email.dmarc_none",
            M,
            "DMARC is in watch-only mode (p=none)",
            loc="_dmarc.example.com",
            summary="Your DMARC policy is p=none: receiving servers report spoofed mail but still "
            "deliver it.",
            cat=Category.email,
            record="v=DMARC1; p=none; rua=mailto:dmarc@example.com",
        )
    ]


def zap_findings() -> list[FindingIn]:
    return [
        F(
            "zap.10098",
            M,
            "Cross-Domain Misconfiguration",
            loc=URL + "/api/session#zap-10098",
            summary="The API answers with Access-Control-Allow-Origin: *, so JavaScript on any "
            "website can call it and read the answer.",
            plugin_id="10098",
            confidence="2",
            urls=[
                {
                    "url": URL + "/api/session",
                    "method": "GET",
                    "evidence": "access-control-allow-origin: *",
                }
            ],
        ),
        F(
            "zap.10027",
            INFO,
            "Information Disclosure - Suspicious Comments",
            loc=URL + "/_next/static/chunks/4n7q2c8xk1vbe.js#zap-10027",
            summary="ZAP flagged a comment containing “TODO: remove debug” in a shipped file.",
            plugin_id="10027",
            confidence="1",
            possible=True,
            urls=[
                {
                    "url": URL + "/_next/static/chunks/4n7q2c8xk1vbe.js",
                    "method": "GET",
                    "evidence": "/* TODO: remove debug flag before launch */",
                }
            ],
        ),
        F(
            "zap.10021",
            INFO,
            "X-Content-Type-Options Header Missing",
            loc=URL + "/_next/static/media/logo.4f2a.svg#zap-10021",
            plugin_id="10021",
            confidence="2",
        ),
    ]


def re_findings() -> list[FindingIn]:
    return [
        F(
            "re.hidden_routes",
            M,
            "Private-looking routes named in your JavaScript",
            loc=URL + "/#re-hidden-routes",
            summary="Four JavaScript files name three admin routes. Anyone can read these names.",
            cat=Category.re,
            routes=["/admin", "/admin/orders", "/admin/orders/export"],
        ),
        F(
            "re.comments_left",
            INFO,
            "Developer comments left in shipped scripts",
            loc=URL + "/#re-comments",
            summary="One script still contains developer comments.",
            cat=Category.re,
            sample="/* used by the export page, keep in sync with orders */",
        ),
    ]
