"""Tests for the Scans list filters (status incl. "partial", what started it, check, age) and the
Issues list's age (first found in the last N hours), source and check-prefix filters.

Uses: app.models, app.services.findings, the API client. Used by: pytest.
"""

from datetime import timedelta

from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import App, Finding, Job, Scan
from app.services.findings import record_results
from core.findings import Category, FindingIn, Severity
from tests.helpers import client, setup_admin


def _scan(
    db: Session,
    app_id: int,
    *,
    status: str = "done",
    trigger: str = "manual",
    age_hours: float = 0,
    kinds: tuple[str, ...] = ("headers",),
    failed: bool = False,
) -> int:
    s = Scan(
        app_id=app_id,
        kind="custom",
        trigger=trigger,
        status=status,
        summary={"failed_checks": ["tls"]} if failed else {},
        created_at=utcnow() - timedelta(hours=age_hours),
    )
    db.add(s)
    db.flush()
    for k in kinds:
        db.add(Job(kind=k, payload={"app_id": app_id}, scan_id=s.id, status="done"))
    db.flush()
    return s.id


def test_scan_filters(db: Session) -> None:
    c = client()
    setup_admin(c)
    app_id = c.post("/api/apps", json={"url": "https://shop.example"}).json()["id"]
    other = c.post("/api/apps", json={"url": "https://blog.example"}).json()["id"]
    done = _scan(db, app_id)
    partial = _scan(db, app_id, failed=True, kinds=("headers", "tls"))
    running = _scan(db, app_id, status="running", kinds=("tls",))
    failed = _scan(db, app_id, status="failed", trigger="schedule", age_hours=48)
    old = _scan(db, app_id, trigger="commit", age_hours=24 * 20, kinds=("code_scan",))
    elsewhere = _scan(db, other)
    db.commit()

    def ids(**params: object) -> set[int]:
        r = c.get("/api/scans", params=params)
        assert r.status_code == 200, r.text
        return {s["id"] for s in r.json()}

    assert ids() == {done, partial, running, failed, old, elsewhere}
    assert ids(app_id=app_id, status="done") == {done, partial, old}
    assert ids(status="partial") == {partial}
    assert ids(status=["queued", "running"]) == {running}
    assert ids(status=["failed", "partial"]) == {failed, partial}
    assert ids(trigger="schedule") == {failed}
    assert ids(trigger=["manual", "first"], app_id=app_id) == {done, partial, running}
    assert ids(check="tls") == {partial, running}
    assert ids(check="code_scan") == {old}
    assert ids(within_hours=24) == {done, partial, running, elsewhere}
    assert ids(within_hours=24 * 7) == {done, partial, running, failed, elsewhere}
    assert ids(within_hours=24 * 7, check="headers", status="done") == {done, partial, elsewhere}
    assert c.get("/api/scans", params={"within_hours": 0}).status_code == 422


def test_issue_age_filter(db: Session) -> None:
    c = client()
    setup_admin(c)
    app_id = c.post("/api/apps", json={"url": "https://shop.example"}).json()["id"]
    app = db.get(App, app_id)
    assert app is not None
    found = [
        FindingIn(
            check_id=k,
            category=Category.security,
            severity=Severity.medium,
            title=k,
            location="https://shop.example/",
        )
        for k in ("new.one", "old.one")
    ]
    record_results(db, app, "headers", found)
    db.flush()

    old = db.query(Finding).filter(Finding.check_id == "old.one").one()
    old.first_seen = utcnow() - timedelta(days=10)
    db.commit()

    def checks(**params: object) -> list[str]:
        r = c.get("/api/issues", params={"app_id": app_id, **params})
        assert r.status_code == 200, r.text
        return sorted(i["check_id"] for i in r.json()["items"])

    assert checks() == ["new.one", "old.one"]
    assert checks(within_hours=24) == ["new.one"]
    assert checks(within_hours=24 * 30) == ["new.one", "old.one"]


def test_issue_source_and_check_filters(db: Session) -> None:
    """The app pages ask for issues by the check that found them (Privacy and scripts) or by
    check_id prefix (Email and domain: domain. and lookalike.)."""
    c = client()
    setup_admin(c)
    app_id = c.post("/api/apps", json={"url": "https://shop.example"}).json()["id"]
    app = db.get(App, app_id)
    assert app is not None

    def found(*check_ids: str) -> list[FindingIn]:
        return [
            FindingIn(
                check_id=k,
                category=Category.security,
                severity=Severity.medium,
                title=k,
                location="https://shop.example/",
            )
            for k in check_ids
        ]

    record_results(db, app, "page_visit", found("cookie.no_secure"))
    record_results(db, app, "lookalike", found("lookalike.registered"))
    record_results(db, app, "tls", found("domain.expiring", "tls.weak_100"))
    db.commit()

    def checks(**params: object) -> list[str]:
        r = c.get("/api/issues", params={"app_id": app_id, **params})
        assert r.status_code == 200, r.text
        return sorted(i["check_id"] for i in r.json()["items"])

    assert checks(source="page_visit") == ["cookie.no_secure"]
    assert checks(source=["page_visit", "tls"]) == [
        "cookie.no_secure",
        "domain.expiring",
        "tls.weak_100",
    ]
    assert checks(check=["domain.", "lookalike."]) == ["domain.expiring", "lookalike.registered"]
    # A prefix is literal: "_" and "%" are not wildcards.
    assert checks(check="tls._") == []


def test_issue_search_finds_a_secflash_code(db: Session) -> None:
    c = client()
    setup_admin(c)
    app_id = c.post("/api/apps", json={"url": "https://shop.example"}).json()["id"]
    app = db.get(App, app_id)
    assert app is not None
    items = [
        FindingIn(
            check_id=check,
            category=Category.security,
            severity=Severity.medium,
            title=title,
            location="https://shop.example/",
        )
        for check, title in (
            ("headers.csp_missing", "No content security policy"),
            ("headers.csp_unsafe_inline", "CSP allows inline scripts"),
        )
    ]
    record_results(db, app, "headers", items)
    db.commit()

    def titles(q: str) -> list[str]:
        r = c.get("/api/issues", params={"q": q})
        assert r.status_code == 200, r.text
        return [i["title"] for i in r.json()["items"]]

    assert titles("sf-sec-104") == ["CSP allows inline scripts"]  # by code, any case
    assert titles("SF-SEC-103") == ["No content security policy"]
    assert titles("SF-SEC-999") == []  # a code nothing has
    assert sorted(titles("content security")) == ["No content security policy"]  # still by title
