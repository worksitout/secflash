"""Tests for storing findings: new, fixed when gone, came back, ignored stays ignored.

Uses: app.services.findings, the db fixture. Used by: pytest.
"""

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import App, Finding, FindingEvent
from app.services.findings import OUT_OF_SCOPE, record_results
from app.services.projects import default_project
from core.findings import Category, FindingIn, Severity


def _app(db: Session) -> App:
    s = App(project_id=default_project(db).id, name="x", url="https://x.example", host="x.example")
    db.add(s)
    db.flush()
    return s


def _f(check: str, loc: str = "https://x.example/") -> FindingIn:
    return FindingIn(
        check_id=check,
        category=Category.security,
        severity=Severity.medium,
        title=check,
        location=loc,
    )


def test_lifecycle(db: Session) -> None:
    app = _app(db)
    out = record_results(db, app, "headers", [_f("a"), _f("b")])
    assert len(out.new) == 2
    out = record_results(db, app, "headers", [_f("a")])
    assert [f.check_id for f in out.fixed] == ["b"]
    assert [f.check_id for f in out.still_open] == ["a"]
    out = record_results(db, app, "headers", [_f("a"), _f("b")])
    assert [f.check_id for f in out.came_back] == ["b"]
    kinds = sorted(e.kind for e in db.query(FindingEvent).all())
    assert kinds == ["came_back", "first_seen", "first_seen", "fixed"]


def test_ok_items_are_not_stored_and_other_sources_untouched(db: Session) -> None:
    app = _app(db)
    record_results(db, app, "email_dns", [_f("dmarc")])
    ok = FindingIn(check_id="x", category=Category.security, severity=Severity.ok, title="fine")
    out = record_results(db, app, "headers", [ok])
    assert out.new == [] and out.fixed == []


def test_ignored_stays_ignored(db: Session) -> None:
    app = _app(db)
    out = record_results(db, app, "headers", [_f("a")])
    out.new[0].status = "ignored"
    db.flush()
    out = record_results(db, app, "headers", [])
    assert out.fixed == []
    out = record_results(db, app, "headers", [_f("a")])
    assert out.came_back == [] and out.new == []


def test_out_of_scope_moves_to_ignored_and_comes_back(db: Session) -> None:
    app = _app(db)
    record_results(db, app, "code_scan", [_f("a", "me/shop/a.test.ts"), _f("b", "me/shop/b.ts")])

    def gone(f: Finding) -> bool:
        return f.location.endswith(".test.ts")

    out = record_results(db, app, "code_scan", [_f("b", "me/shop/b.ts")], out_of_scope=gone)
    assert out.fixed == []
    a = db.scalar(select(Finding).where(Finding.check_id == "a"))
    assert a is not None and (a.status, a.ignored_reason) == ("ignored", OUT_OF_SCOPE)
    # Back in scope and reported again: open, not left ignored.
    out = record_results(db, app, "code_scan", [_f("a", "me/shop/a.test.ts")], out_of_scope=gone)
    assert a.status == "open" and a.ignored_reason == "" and a in out.still_open


def test_unchecked_pages_and_checks_stay_open(db: Session) -> None:
    # A page that failed to load, or a scanner that didn't run, proves nothing is fixed.
    app = _app(db)
    home, shop = "https://x.example/", "https://x.example/shop"
    record_results(
        db,
        app,
        "page_visit",
        [_f("a", home), _f("b", shop), _f("c", shop + "#cookie=sid"), _f("nuclei.git", home)],
    )
    out = record_results(
        db,
        app,
        "page_visit",
        [_f("a", home)],
        unchecked_pages=[shop],
        unchecked_checks=["nuclei."],
    )
    assert out.fixed == []
    out = record_results(db, app, "page_visit", [_f("a", home)])
    assert sorted(f.check_id for f in out.fixed) == ["b", "c", "nuclei.git"]
