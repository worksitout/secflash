"""Tests for reports: the older fields (open issues, Fix first, fixed in this scan, is_latest), the
report shaped by what ran (groups and subgroups only for checks that ran, passed checks, not-checked
lines, overall from the groups that ran), deltas and "since previous scan" from the second scan
on, one row when ZAP repeats a headers finding, compact re-check reports, the host block and each
check's outcome in What ran, and the live report of a running scan. Plus the Activity log's
filters (who and text).

Uses: app.services (findings, scans), the API client. Used by: pytest.
"""

from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import App, CheckResult, Job, Scan
from app.services.events import log_event
from app.services.findings import record_results
from app.services.scans import maybe_close_scan
from core.findings import Category, FindingIn, Severity
from tests.helpers import client, setup_admin


def _f(check: str, sev: Severity, cat: Category = Category.security, **ev: Any) -> FindingIn:
    return FindingIn(
        check_id=check, category=cat, severity=sev, title=check, location="https://x/", evidence=ev
    )


def _scan(
    db: Session,
    app: App,
    found: dict[str, list[FindingIn]],
    *,
    data: dict[str, dict[str, Any]] | None = None,
    failed: dict[str, str] | None = None,
    kind: str = "custom",
    summary: dict[str, Any] | None = None,
) -> Scan:
    """A finished scan that ran the given checks (job kind -> its findings)."""
    now = utcnow()
    s = Scan(app_id=app.id, kind=kind, trigger="manual", status="running", started_at=now)
    s.summary = summary or {}
    db.add(s)
    db.flush()
    for k, items in found.items():
        db.add(Job(kind=k, scan_id=s.id, status="done", attempts=1, locked_at=now, finished_at=now))
        source = "zap" if k.startswith("zap") else k
        # Like worker.jobs.save: passing results go into the stored result.
        passed = [{"check_id": f.check_id, "title": f.title} for f in items if f.severity == "ok"]
        result = {**(data or {}).get(k, {}), **({"passed": passed} if passed else {})}
        db.add(CheckResult(app_id=app.id, scan_id=s.id, source=source, data=result))
        record_results(db, app, source, items, scan=s)
    for k, err in (failed or {}).items():
        db.add(Job(kind=k, scan_id=s.id, status="failed", attempts=2, last_error=err))
    db.flush()
    maybe_close_scan(db, s)
    db.commit()
    return s


def _app(db: Session) -> tuple[App, TestClient]:
    c = client()
    setup_admin(c)
    app = db.get(App, c.post("/api/apps", json={"url": "https://shop.example"}).json()["id"])
    assert app is not None
    return app, c


def test_report_contents(db: Session) -> None:
    app, c = _app(db)
    first = _scan(
        db,
        app,
        {
            "headers": [
                _f("headers.no_https", Severity.critical),
                _f("headers.csp_missing", Severity.medium),
                _f("headers.nosniff_missing", Severity.info),
            ]
        },
    )
    second = _scan(
        db,
        app,
        {
            "headers": [
                _f("headers.no_https", Severity.critical),
                _f("headers.nosniff_missing", Severity.info),
            ]
        },
    )
    r = c.get(f"/api/reports/{second.id}").json()
    assert [f["check_id"] for f in r["open"]] == ["headers.no_https", "headers.nosniff_missing"]
    assert r["open"][0]["code"] == "SF-SEC-201"
    assert [f["check_id"] for f in r["fix_first"]] == ["headers.no_https"]  # no info in Fix first
    assert [f["check_id"] for f in r["fixed_in_scan"]] == ["headers.csp_missing"]
    assert r["is_latest"] is True and r["app"]["id"] == app.id
    assert c.get(f"/api/reports/{first.id}").json()["is_latest"] is False
    # Since the previous scan: the CSP issue was fixed.
    assert r["previous"]["id"] == first.id
    assert [x["code"] for x in r["changes"]["fixed"]] == ["SF-SEC-103"]
    assert c.get("/api/reports/99999").status_code == 404


def _live(db: Session, app: App, done: dict[str, list[FindingIn]], waiting: dict[str, str]) -> Scan:
    """A running scan: the `done` checks finished with these findings, the `waiting` ones are in
    the given job status (queued or running)."""
    now = utcnow()
    s = Scan(app_id=app.id, kind="custom", trigger="manual", status="running", started_at=now)
    s.summary = {}
    db.add(s)
    db.flush()
    for k, items in done.items():
        db.add(Job(kind=k, scan_id=s.id, status="done", attempts=1, locked_at=now, finished_at=now))
        db.add(CheckResult(app_id=app.id, scan_id=s.id, source=k, data={}))
        record_results(db, app, k, items, scan=s)
    for k, st in waiting.items():
        db.add(Job(kind=k, scan_id=s.id, status=st, attempts=0))
    db.commit()
    return s


def test_live_report_shows_finished_groups(db: Session) -> None:
    """A running scan has a report too: built from the checks that finished, a group showing only
    once none of its checks is still to come, no not-checked groups, no changes, What ran only
    the finished checks. The export still waits for the end."""
    app, c = _app(db)
    _scan(db, app, {"headers": [_f("headers.csp_missing", Severity.medium)]})  # a previous scan
    found = {"headers": [_f("headers.no_https", Severity.critical)]}
    s = _live(db, app, found, {"speed": "queued"})
    r = c.get(f"/api/reports/{s.id}")
    assert r.status_code == 200
    body = r.json()
    assert body["scan"]["status"] == "running"
    assert [g["key"] for g in body["groups"]] == ["security"]  # speed hasn't run yet
    assert [x["kind"] for x in body["ran"]] == ["headers"]
    assert body["not_checked"] == [] and body["changes"] is None
    assert c.get(f"/api/reports/{s.id}/export").status_code == 404
    # The scan's jobs say when each one started, for the report's Run details.
    jobs = {j["kind"]: j for j in c.get(f"/api/scans/{s.id}").json()["jobs"]}
    assert jobs["headers"]["started_at"] and jobs["speed"]["started_at"] is None

    # tls feeds Security (and Email and domain) and is still running: neither group shows yet.
    s2 = _live(db, app, {"headers": []}, {"tls": "running"})
    assert c.get(f"/api/reports/{s2.id}").json()["groups"] == []

    # Queued, nothing finished: an empty report, not a 404.
    s3 = _live(db, app, {}, {"headers": "queued"})
    body3 = c.get(f"/api/reports/{s3.id}").json()
    assert body3["groups"] == [] and body3["ran"] == []


def test_report_follows_what_ran(db: Session) -> None:
    app, c = _app(db)
    s = _scan(
        db,
        app,
        {
            "headers": [_f("headers.csp_unsafe_inline", Severity.medium)],
            "tls": [_f("tls.grade", Severity.ok)],
        },
        data={"tls": {}},
    )
    r = c.get(f"/api/reports/{s.id}").json()
    assert [g["key"] for g in r["groups"]] == ["security", "email"]  # tls covers domain expiry
    sec = r["groups"][0]
    assert [x["number"] for x in sec["subgroups"]] == [100, 200]
    headers = sec["subgroups"][0]
    assert [x["code"] for x in headers["rows"]] == ["SF-SEC-104"]
    assert headers["rows"][0]["text"] == "preset" and headers["rows"][0]["preset"]["steps"]
    assert "Strict-Transport-Security set" in headers["passed"]
    tls = sec["subgroups"][1]["passed"]
    assert "tls.grade" in tls and "TLS set up well" not in tls  # the ok result's own title
    names = {x["name"]: x["reason"] for x in sec["not_checked"]}
    assert names["Code"] == "no repo connected" and "Attack tests (ZAP)" in names
    assert {g["key"] for g in r["not_checked"]} == {"exposure", "speed"}
    assert "speed" in next(g for g in r["not_checked"] if g["key"] == "speed")["kinds"]
    # Email ran only its domain part (tls), so it has no score; overall is Security's.
    assert r["groups"][1]["score"] is None
    assert r["overall"]["groups_counted"] == 1 and r["overall"]["delta"] is None
    assert r["overall"]["score"] == r["groups"][0]["score"]
    assert r["previous"] is None and r["changes"] is None  # first scan
    assert r["severity"] == {"critical": 0, "medium": 1, "info": 0}
    assert r["report"]["id"] == f"SF-R-{s.id:04d}" and r["report"]["mode"] == "full"


def test_zap_repeat_is_one_row_and_deltas(db: Session) -> None:
    app, c = _app(db)
    _scan(db, app, {"headers": [_f("headers.nosniff_missing", Severity.info)]})
    s = _scan(
        db,
        app,
        {
            "headers": [_f("headers.nosniff_missing", Severity.info)],
            "zap_baseline": [_f("zap.10021", Severity.info, plugin_id="10021")],
        },
    )
    r = c.get(f"/api/reports/{s.id}").json()
    sec = r["groups"][0]
    rows = [x for sub in sec["subgroups"] for x in sub["rows"]]
    assert [x["code"] for x in rows] == ["SF-SEC-106"]
    assert rows[0]["also_found_by"] == ["Also found by ZAP · rule 10021"]
    # The ZAP duplicate still costs its point in the security score (core.scoring).
    assert sec["delta"] == -1 and r["previous"] is not None


def test_recheck_report_is_compact(db: Session) -> None:
    app, c = _app(db)
    _scan(db, app, {"headers": [_f("headers.csp_missing", Severity.medium)]})
    from app.models import Finding

    f = db.query(Finding).one()
    s = _scan(db, app, {"headers": []}, kind="recheck", summary={"finding_id": f.id})
    r = c.get(f"/api/reports/{s.id}").json()
    assert r["report"]["mode"] == "compact" and r["report"]["title"] == "Re-check: fixed"
    assert [x["code"] for x in r["compact_rows"]] == ["SF-SEC-103"]


def test_outcomes_and_host_block(db: Session) -> None:
    app, c = _app(db)
    s = _scan(
        db,
        app,
        {
            "headers": [],
            "lookalike": [_f("lookalike.registered", Severity.medium)],
            "speed": [],
        },
        data={
            "lookalike": {"partial": True, "checked": 378, "total": 379},
            "speed": {"skipped": "Add your Google API key in Integrations."},
        },
        failed={"code_scan": "no GitHub repo connected (App settings)"},
        summary={
            "host_blocked": {
                "vendor": "Vercel",
                "kind": "challenge",
                "evidence": "x-vercel-mitigated: challenge",
                "check": "headers",
            }
        },
    )
    r = c.get(f"/api/reports/{s.id}").json()
    ran = {x["kind"]: x["outcome"] for x in r["ran"]}
    assert ran["headers"]["kind"] == "blocked"
    assert ran["lookalike"]["kind"] == "partial" and "378 of 379" in ran["lookalike"]["progress"]
    assert ran["speed"]["kind"] == "setup"
    assert ran["speed"]["action"]["to"] == "?integrations=google"
    assert ran["code_scan"]["kind"] == "setup"
    assert r["host_block"]["vendor"] == "Vercel" and r["host_block"]["docs"]
    speed = next(g for g in r["groups"] if g["key"] == "speed")
    assert speed["score"] is None and speed["outcome"]["kind"] == "setup"
    perf = speed["devices"][0]["subgroups"][0]
    assert perf["ran"] is False and perf["passed"] == []  # a check that couldn't run never passes


def test_activity_filters(db: Session) -> None:
    c = client()
    setup_admin(c)
    log_event(db, "settings_changed", "Settings changed: theme", actor="user")
    log_event(db, "scan_started", "Full scan started by Claude", actor="mcp")
    db.commit()
    by_mcp = c.get("/api/events", params={"actor": "mcp"}).json()
    assert [e["message"] for e in by_mcp] == ["Full scan started by Claude"]
    found = c.get("/api/events", params={"q": "theme"}).json()
    assert [e["kind"] for e in found] == ["settings_changed"]
