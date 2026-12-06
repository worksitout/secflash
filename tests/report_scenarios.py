"""Eight report scenarios built in the test database the way the worker would leave them: a full
scan (with an earlier scan to compare), Site basics only, Speed only, ZAP only, a single re-check,
a first scan, a clean scan and a scan with failures and a host block. tests/test_report_scenarios.py
checks each; with SECFLASH_WRITE_REPORT_FIXTURES=1 it also writes their reports as JSON for the
dashboard's tests and screenshots (web/src/components/report/fixtures/).
Uses: app.models, app.services (findings, scans), tests.report_scenario_data.
Used by: tests/test_report_scenarios.py.
"""

from collections.abc import Callable
from datetime import timedelta
from typing import Any

from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import App, AppPage, CheckResult, Finding, FindingEvent, Job, Scan
from app.services.findings import record_results
from app.services.projects import default_project
from app.services.scans import maybe_close_scan
from core.findings import Category, FindingIn
from tests.report_scenario_data import (
    INFO,
    OK,
    SPEED_DATA,
    URL,
    F,
    M,
    email_findings,
    headers_findings,
    re_findings,
    speed_findings,
    speed_runs,
    zap_findings,
)

SOURCE = {"zap_baseline": "zap", "zap_full": "zap"}
# job kind -> seconds it took
TIME = {
    "headers": 6,
    "tls": 9,
    "email_dns": 13,
    "speed": 52,
    "attack_surface": 14,
    "waf_present": 4,
    "lookalike": 150,
    "zap_baseline": 240,
    "zap_full": 540,
    "page_visit": 38,
    "js_checks": 7,
    "re_static": 70,
    "re_probe": 21,
    "exposed": 19,
    "load_test": 40,
    "code_scan": 3,
    "api_test": 12,
}


def make_app(db: Session, url: str = URL) -> App:
    app = App(
        project_id=default_project(db).id,
        name="Example Shop",
        url=url,
        host=url.removeprefix("https://"),
    )
    app.pages.append(AppPage(url=url + "/", label="Home"))
    db.add(app)
    db.flush()
    return app


def run_scan(
    db: Session,
    app: App,
    found: dict[str, list[FindingIn]],
    *,
    data: dict[str, dict[str, Any]] | None = None,
    failed: dict[str, str] | None = None,
    kind: str = "custom",
    trigger: str = "manual",
    summary: dict[str, Any] | None = None,
    ago: timedelta = timedelta(0),
    extra: Callable[[Scan], None] | None = None,
) -> Scan:
    """A finished scan: each job kind in `found` ran and reported those findings; `failed` jobs
    ended with that error. Passing results are kept on the stored result like worker.jobs.save."""
    now = utcnow() - ago
    total = sum(TIME.get(k, 5) for k in [*found, *(failed or {})])
    start = now - timedelta(seconds=total)
    scan = Scan(
        app_id=app.id,
        kind=kind,
        trigger=trigger,
        status="running",
        started_at=start,
        created_at=start,
        summary=summary or {},
    )
    db.add(scan)
    db.flush()
    t = start
    for k, items in found.items():
        took = timedelta(seconds=TIME.get(k, 5))
        attempts = 2 if k == "zap_full" and not failed else 1
        db.add(
            Job(
                kind=k,
                scan_id=scan.id,
                status="done",
                attempts=attempts,
                last_error="the worker stopped while running this check (out of memory?)"
                if attempts > 1
                else "",
                created_at=t,
                locked_at=t,
                finished_at=t + took,
            )
        )
        t += took
        source = SOURCE.get(k, k)
        passed = [{"check_id": f.check_id, "title": f.title} for f in items if f.severity == OK]
        result = {**(data or {}).get(k, {}), **({"passed": passed} if passed else {})}
        db.add(CheckResult(app_id=app.id, scan_id=scan.id, source=source, data=result, at=t))
        record_results(db, app, source, items, scan=scan)
    for k, err in (failed or {}).items():
        took = timedelta(seconds=TIME.get(k, 5))
        db.add(
            Job(
                kind=k,
                scan_id=scan.id,
                status="failed",
                attempts=2,
                last_error=err,
                created_at=t,
                locked_at=t,
                finished_at=t + took,
            )
        )
        t += took
    if extra:
        extra(scan)
    db.flush()
    maybe_close_scan(db, scan)
    scan.finished_at = max(t, utcnow() - ago)  # after the findings were recorded
    if ago:  # an older scan: its findings were first seen back then too
        recent = utcnow() - timedelta(minutes=5)
        for fe in db.query(FindingEvent).filter(FindingEvent.at > recent):
            fe.at -= ago
        for f in db.query(Finding).filter(Finding.app_id == app.id):
            f.first_seen -= ago
            f.last_seen -= ago
    db.commit()
    return scan


def build(db: Session, name: str) -> Scan:
    """Build one scenario; returns the scan whose report it is."""
    return SCENARIOS[name](db)


def full(db: Session) -> Scan:
    app = make_app(db)
    before = run_scan(
        db,
        app,
        {
            "headers": [
                *headers_findings()[1:],
                F("headers.version_leak", INFO, "Server version shown in headers"),
            ],
            "tls": [F("tls.grade", OK, "SSL Labs grade A+")],
            "email_dns": email_findings(),
            "speed": [
                *speed_findings(),
                F(
                    "speed.lh.render-blocking-insight",
                    M,
                    "Render-blocking font file",
                    cat=Category.speed,
                    devices=["mobile"],
                ),
            ],
        },
        data={"speed": SPEED_DATA},
        ago=timedelta(days=8),
        extra=lambda s: speed_runs(db, app, s, 68, 93),
    )
    del before
    found = {
        "headers": headers_findings(),
        "tls": [F("tls.grade", OK, "SSL Labs grade A+")],
        "email_dns": email_findings(),
        "speed": speed_findings(),
        "attack_surface": [],
        "waf_present": [F("waf.present", OK, "Web firewall in front (Vercel)")],
        "lookalike": [
            F("lookalike.none", OK, "No registered look-alikes (378 of 379 names checked)")
        ],
        "zap_baseline": zap_findings(),
        "zap_full": [],
        "re_static": re_findings(),
        "re_probe": [],
        # Nuclei's info-level detect templates: facts about the host, not issues; and its
        # missing-headers template, which repeats our headers check.
        "exposed": [
            F(
                "nuclei.spf-record-detect",
                INFO,
                "SPF Record - Detection",
                template="spf-record-detect",
                extracted=["v=sp…all"],
                tags=["dns", "spf", "discovery"],
            ),
            F(
                "nuclei.ssl-issuer",
                INFO,
                "Detect SSL Certificate Issuer",
                template="ssl-issuer",
                extracted=["Let'…rypt"],
                tags=["ssl", "tls", "discovery"],
            ),
            F(
                "nuclei.http-missing-security-headers",
                INFO,
                "HTTP Missing Security Headers",
                template="http-missing-security-headers",
                matcher="x-frame-options",
            ),
        ],
        "load_test": [
            F(
                "load.blocked_by_host",
                INFO,
                "Vercel's firewall blocked the load test after 28 requests",
                loc=URL + "/#load",
                summary="Vercel treated the test as an attack and challenged SecFlash after 28 "
                "requests, so the test stopped. Your DDoS protection works; capacity was not "
                "measured.",
                cat=Category.speed,
                statuses={"200": 28, "403": 10},
                first_blocked_at=29,
            )
        ],
    }
    return run_scan(
        db,
        app,
        found,
        data={
            "speed": SPEED_DATA,
            "lookalike": {"partial": True, "checked": 378, "total": 379},
            "attack_surface": {"errors": ["crt.sh was down; subdomains from DNS only"]},
        },
        summary={
            "host_blocked": {
                "vendor": "Vercel",
                "kind": "challenge",
                "evidence": "x-vercel-mitigated: challenge",
                "check": "load_test",
                "at": utcnow().isoformat(),
            }
        },
        extra=lambda s: speed_runs(db, app, s, 71, 94),
    )


def basics(db: Session) -> Scan:
    app = make_app(db)
    return run_scan(
        db,
        app,
        {
            "headers": headers_findings(),
            "tls": [F("tls.grade", OK, "SSL Labs grade A+")],
            "email_dns": email_findings(),
            "waf_present": [F("waf.present", OK, "Web firewall in front (Vercel)")],
            "lookalike": [F("lookalike.none", OK, "No registered look-alikes")],
            "attack_surface": [],
        },
    )


def speed_only(db: Session) -> Scan:
    app = make_app(db)
    return run_scan(
        db,
        app,
        {"speed": speed_findings(both=False)},
        data={
            "speed": {
                **SPEED_DATA,
                "strategies": ["mobile"],
                # The Chrome UX Report API isn't turned on for the key: only Real visitors misses.
                "errors": ["CrUX (mobile): HTTP 403 from chromeuxreport.googleapis.com"],
            }
        },
        extra=lambda s: speed_runs(db, app, s, 71, None),
    )


def zap_only(db: Session) -> Scan:
    app = make_app(db)
    return run_scan(db, app, {"zap_baseline": zap_findings(), "zap_full": []})


def recheck(db: Session) -> Scan:
    app = make_app(db)
    run_scan(db, app, {"email_dns": email_findings()}, ago=timedelta(hours=2))
    f = db.query(Finding).filter_by(app_id=app.id, check_id="email.dmarc_none").one()
    return run_scan(
        db,
        app,
        {"email_dns": email_findings()},
        kind="recheck",
        trigger="recheck",
        summary={"finding_id": f.id, "check": "email_dns"},
    )


def first(db: Session) -> Scan:
    app = make_app(db)
    return run_scan(
        db,
        app,
        {
            "headers": headers_findings(),
            "tls": [F("tls.grade", OK, "SSL Labs grade A+")],
            "email_dns": email_findings(),
            "re_static": re_findings(),
            "re_probe": [],
        },
    )


def clean(db: Session) -> Scan:
    app = make_app(db)
    return run_scan(
        db,
        app,
        {
            "headers": [F("headers.observatory", OK, "Mozilla Observatory grade: A+")],
            "tls": [F("tls.grade", OK, "SSL Labs grade A+")],
            "email_dns": [],
            "waf_present": [F("waf.present", OK, "Web firewall in front (Cloudflare)")],
        },
    )


def failures(db: Session) -> Scan:
    app = make_app(db)
    return run_scan(
        db,
        app,
        {
            "headers": headers_findings()[:1],
            "lookalike": [
                F(
                    "lookalike.registered",
                    M,
                    "2 look-alike domains are registered",
                    cat=Category.security,
                    count=2,
                )
            ],
            "speed": [],
            "load_test": [],
        },
        data={
            "lookalike": {"partial": True, "checked": 378, "total": 379},
            "speed": {"skipped": "Add your Google API key in Integrations."},
            "load_test": {"requests": 38},
        },
        failed={
            "zap_full": "the worker stopped while running this check (out of memory?)",
            "api_test": "RuntimeError: schemathesis produced no report (exit 2)\nTraceback (most "
            "recent call last):\n  ...",
            "code_scan": "no GitHub repo connected (App settings)",
            "attack_surface": "blocked by the SSRF guard: 10.0.0.5 is a private address",
        },
        summary={
            "host_blocked": {
                "vendor": "Vercel",
                "kind": "challenge",
                "evidence": "x-vercel-mitigated: challenge",
                "check": "load_test",
                "at": utcnow().isoformat(),
            }
        },
    )


SCENARIOS: dict[str, Callable[[Session], Scan]] = {
    "full": full,
    "basics": basics,
    "speed": speed_only,
    "zap": zap_only,
    "recheck": recheck,
    "first": first,
    "clean": clean,
    "failures": failures,
}
