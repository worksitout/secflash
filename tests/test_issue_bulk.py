"""Tests for acting on many issues at once (POST /api/issues/bulk) and "Mark as fixed": ignore with
one reason (critical ones too), reopen, mark fixed until the next scan confirms or reopens it,
re-check one scan per app and check (never attack-style), the limits, Activity entries; the
Issues list's sort, paging and counts per severity; and marking picked alerts seen.

Uses: app.models, app.services.findings, the API client. Used by: pytest.
"""

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Alert, App, Event, Finding, FindingEvent, Scan
from app.services.findings import record_results
from core.findings import Category, FindingIn, Severity
from tests.helpers import client, setup_admin


def _found(check_id: str, severity: Severity = Severity.medium, loc: str = "/") -> FindingIn:
    return FindingIn(
        check_id=check_id,
        category=Category.security,
        severity=severity,
        title=check_id,
        location=f"https://shop.example{loc}",
    )


def _setup(db: Session) -> tuple[TestClient, App]:
    c = client()
    setup_admin(c)
    app_id = c.post("/api/apps", json={"url": "https://shop.example"}).json()["id"]
    app = db.get(App, app_id)
    assert app is not None
    return c, app


def _ids(db: Session, app_id: int) -> dict[str, int]:
    return {f.check_id: f.id for f in db.scalars(select(Finding).where(Finding.app_id == app_id))}


def _bulk(c: TestClient, action: str, ids: list[int], reason: str = "") -> dict[str, object]:
    r = c.post("/api/issues/bulk", json={"action": action, "ids": ids, "reason": reason})
    assert r.status_code == 200, r.text
    out: dict[str, object] = r.json()
    return out


def test_bulk_ignore_reopen(db: Session) -> None:
    c, app = _setup(db)
    record_results(
        db, app, "headers", [_found("headers.csp", Severity.critical), _found("headers.hsts")]
    )
    db.commit()
    ids = _ids(db, app.id)
    both = [ids["headers.csp"], ids["headers.hsts"]]

    r = c.post("/api/issues/bulk", json={"action": "ignore", "ids": both, "reason": " "})
    assert r.status_code == 422
    out = _bulk(c, "ignore", [*both, 999_999], "Behind a VPN, not public")
    assert out["changed"] == 2
    assert out["skipped"] == [{"id": 999_999, "reason": "no such issue"}]
    db.expire_all()
    rows = [db.get(Finding, i) for i in both]
    assert all(f is not None and f.status == "ignored" for f in rows)
    assert all(f is not None and f.ignored_reason == "Behind a VPN, not public" for f in rows)
    ev = db.scalars(select(Event).where(Event.kind == "issue_ignored")).all()
    assert len(ev) == 1 and ev[0].actor == "user" and ev[0].data["finding_ids"] == both

    out = _bulk(c, "reopen", both)
    assert out["changed"] == 2
    out = _bulk(c, "reopen", both)
    assert out["changed"] == 0 and {s["reason"] for s in out["skipped"]} == {"already open"}  # type: ignore[union-attr]


def test_mark_fixed_then_scan_confirms_or_reopens(db: Session) -> None:
    c, app = _setup(db)
    record_results(db, app, "headers", [_found("headers.csp"), _found("headers.hsts")])
    db.commit()
    ids = _ids(db, app.id)
    out = _bulk(c, "fix", [ids["headers.csp"], ids["headers.hsts"]])
    assert out["changed"] == 2
    listed = c.get("/api/issues", params={"app_id": app.id, "status": "fixed"}).json()["items"]
    assert {i["check_id"]: i["manual_fixed"] for i in listed} == {
        "headers.csp": True,
        "headers.hsts": True,
    }
    assert c.get(f"/api/apps/{app.id}/summary").json()["open_issues"]["medium"] == 0

    # The next headers run still sees the CSP problem but not the HSTS one.
    record_results(db, app, "headers", [_found("headers.csp")])
    db.commit()
    db.expire_all()
    csp, hsts = db.get(Finding, ids["headers.csp"]), db.get(Finding, ids["headers.hsts"])
    assert csp is not None and csp.status == "open" and not csp.manual_fixed
    assert hsts is not None and hsts.status == "fixed" and not hsts.manual_fixed
    kinds = [
        e.kind
        for e in db.scalars(
            select(FindingEvent).where(FindingEvent.finding_id == csp.id).order_by(FindingEvent.id)
        )
    ]
    assert kinds == ["first_seen", "marked_fixed", "came_back"]
    assert db.scalars(select(Event).where(Event.kind == "issue_came_back")).first() is not None

    # One issue at a time works too, and reopening clears the mark.
    r = c.patch(f"/api/issues/{csp.id}", json={"status": "fixed"})
    assert r.status_code == 200 and r.json()["manual_fixed"] is True
    r = c.patch(f"/api/issues/{csp.id}", json={"status": "open"})
    assert r.json()["status"] == "open" and r.json()["manual_fixed"] is False


def test_bulk_recheck_groups_and_skips(db: Session) -> None:
    c, app = _setup(db)
    record_results(db, app, "headers", [_found("headers.csp"), _found("headers.hsts")])
    record_results(db, app, "tls", [_found("tls.weak")])
    record_results(db, app, "load_test", [_found("load.slow")])
    record_results(
        db,
        app,
        "uptime",
        [
            FindingIn(
                check_id="uptime.down",
                category=Category.uptime,
                severity=Severity.critical,
                title="Down",
                location="https://shop.example",
            )
        ],
    )
    db.commit()
    ids = _ids(db, app.id)
    out = _bulk(c, "recheck", list(ids.values()))
    assert out["changed"] == 3  # both headers issues and the tls one
    scan_ids = out["scan_ids"]
    assert isinstance(scan_ids, list) and len(scan_ids) == 2  # one per check
    reasons = {s["id"]: s["reason"] for s in out["skipped"]}  # type: ignore[union-attr]
    assert reasons[ids["uptime.down"]] == "uptime closes by itself"
    assert "attack-style" in reasons[ids["load.slow"]]
    scans = [db.get(Scan, i) for i in scan_ids]
    assert all(s is not None and s.kind == "recheck" for s in scans)
    headers_scan = next(s for s in scans if s is not None and s.summary["check"] == "headers")
    assert sorted(headers_scan.summary["finding_ids"]) == sorted(
        [ids["headers.csp"], ids["headers.hsts"]]
    )
    assert len(db.scalars(select(Event).where(Event.kind == "recheck_started")).all()) == 2

    # A paused app can't be re-checked: the issues are skipped with the reason.
    c.post(f"/api/apps/{app.id}/pause")
    out = _bulk(c, "recheck", [ids["tls.weak"]])
    assert out["changed"] == 0 and out["skipped"] == [
        {"id": ids["tls.weak"], "reason": "app is paused"}
    ]


def test_bulk_limits(db: Session) -> None:
    c, _ = _setup(db)
    assert c.post("/api/issues/bulk", json={"action": "fix", "ids": []}).status_code == 422
    many = list(range(1, 502))
    assert c.post("/api/issues/bulk", json={"action": "fix", "ids": many}).status_code == 422
    assert c.post("/api/issues/bulk", json={"action": "delete", "ids": [1]}).status_code == 422


def test_issue_list_sort_paging_and_counts(db: Session) -> None:
    c, app = _setup(db)
    other_id = c.post("/api/apps", json={"url": "https://blog.example"}).json()["id"]
    other = db.get(App, other_id)
    assert other is not None
    record_results(db, app, "headers", [_found("a.info", Severity.info)])
    record_results(db, app, "tls", [_found("b.crit", Severity.critical)])
    record_results(db, other, "headers", [_found("c.med", Severity.medium)])
    db.commit()

    def checks(**params: object) -> list[str]:
        r = c.get("/api/issues", params=params)
        assert r.status_code == 200, r.text
        return [i["check_id"] for i in r.json()["items"]]

    assert checks() == ["b.crit", "c.med", "a.info"]
    assert checks(sort="newest") == ["c.med", "b.crit", "a.info"]
    assert checks(sort="oldest") == ["a.info", "b.crit", "c.med"]
    assert checks(sort="app") == ["c.med", "b.crit", "a.info"]  # blog.example, then shop.example
    assert checks(limit=1, offset=1) == ["c.med"]
    page = c.get("/api/issues", params={"severity": "critical", "limit": 1}).json()
    assert page["total"] == 1
    assert page["by_severity"] == {"critical": 1, "medium": 1, "info": 1}
    assert c.get("/api/issues", params={"sort": "random"}).status_code == 422


def test_mark_picked_alerts_seen(db: Session) -> None:
    c, app = _setup(db)
    alerts = [Alert(app_id=app.id, kind="app_down", title=f"Down {i}") for i in range(3)]
    db.add_all(alerts)
    db.commit()
    picked = [alerts[0].id, alerts[1].id]
    r = c.post("/api/alerts/seen", json={"ids": picked})
    assert r.status_code == 200 and r.json() == {"changed": 2}
    assert c.post("/api/alerts/seen", json={"ids": picked}).json() == {"changed": 0}
    assert c.get("/api/alerts/unseen-count").json() == {"count": 1}
    assert c.post("/api/alerts/seen", json={"ids": []}).status_code == 422
    ev = db.scalars(select(Event).where(Event.kind == "alerts_seen")).all()
    assert [e.message for e in ev] == ["2 alerts marked seen"]
