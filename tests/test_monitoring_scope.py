"""Tests for Monitoring's scope (all projects, one project, one app) on the server: the feed, the
pull request reviews, the threats answers and the per-app code rows each keep to the project or
app asked for, in the query, and a hosting account's changes (which belong to no project) show
only when nothing is picked.

Uses: the API client, app.models, tests.helpers, tests.threat_fakes. Used by: pytest.
"""

from datetime import timedelta
from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import (
    App,
    AppChange,
    ChangeReview,
    CheckResult,
    CloudChange,
    Finding,
    FindingEvent,
    Project,
    ThreatMatch,
)
from tests.helpers import client, setup_admin
from tests.threat_fakes import add_app, add_threat


def _two_projects(db: Session) -> tuple[App, App, App]:
    """shop and blog in the first project, admin in a second one."""
    shop = add_app(db, "shop", repo="acme/shop")
    blog = add_app(db, "blog")
    tools = Project(name="Tools")
    db.add(tools)
    db.flush()
    admin = add_app(db, "admin", repo="acme/admin")
    admin.project_id = tools.id
    db.commit()
    return shop, blog, admin


def _issue(db: Session, app: App, title: str, **over: Any) -> Finding:
    fields: dict[str, Any] = {
        "app_id": app.id,
        "fingerprint": f"fp-{app.id}-{title}",
        "source": "headers",
        "check_id": "headers.csp_missing",
        "category": "security",
        "severity": "medium",
        "title": title,
    }
    row = Finding(**{**fields, **over})
    db.add(row)
    db.flush()
    db.add(FindingEvent(finding_id=row.id, kind="first_seen", at=utcnow() - timedelta(hours=1)))
    db.flush()
    return row


def _get(c: TestClient, path: str, **query: Any) -> Any:
    r = c.get(path, params=query)
    assert r.status_code == 200, r.text
    return r.json()


def _admin() -> TestClient:
    c = client()
    setup_admin(c)
    return c


def test_the_feed_keeps_to_a_project_or_an_app(db: Session) -> None:
    c = _admin()
    shop, blog, admin = _two_projects(db)
    for app in (shop, blog, admin):
        _issue(db, app, f"On {app.name}")
    db.add(AppChange(app_id=blog.id, part="dns", severity="info", title="DNS moved"))
    db.add(CloudChange(provider="hetzner", title="Firewall rule added"))
    db.commit()

    titles = lambda rows: sorted(r["title"] for r in rows)  # noqa: E731
    everything = _get(c, "/api/monitoring/feed")
    assert titles(everything) == [
        "DNS moved",
        "Firewall rule added",
        "On admin",
        "On blog",
        "On shop",
    ]
    project = _get(c, "/api/monitoring/feed", project_id=shop.project_id)
    assert titles(project) == ["DNS moved", "On blog", "On shop"]
    assert titles(_get(c, "/api/monitoring/feed", app_id=blog.id)) == ["DNS moved", "On blog"]
    assert titles(_get(c, "/api/monitoring/feed", app_id=shop.id)) == ["On shop"]
    # An app asked for inside another project is in neither.
    assert _get(c, "/api/monitoring/feed", project_id=admin.project_id, app_id=shop.id) == []


def test_reviews_keep_to_a_project_or_an_app(db: Session) -> None:
    c = _admin()
    shop, _, admin = _two_projects(db)
    for app, number in ((shop, 7), (admin, 9)):
        db.add(
            ChangeReview(
                app_id=app.id,
                repo=app.repo,
                number=number,
                title=f"PR on {app.name}",
                head_sha="a" * 40,
                base_ref="main",
                status="done",
                verdict="pass",
                result={},
            )
        )
    db.commit()

    numbers = lambda rows: sorted(r["number"] for r in rows)  # noqa: E731
    assert numbers(_get(c, "/api/monitoring/reviews")) == [7, 9]
    assert numbers(_get(c, "/api/monitoring/reviews", project_id=admin.project_id)) == [9]
    assert numbers(_get(c, "/api/monitoring/reviews", app_id=shop.id)) == [7]


def _match(db: Session, threat_id: int, source_id: int, **over: Any) -> None:
    fields: dict[str, Any] = {
        "threat_id": threat_id,
        "source_type": "app_sbom",
        "source_id": source_id,
        "ecosystem": "npm",
        "name": "lodash",
        "version": "4.17.20",
        "exposure": "shipped",
        "state": "affects",
        "fixed_version": "4.17.21",
    }
    db.add(ThreatMatch(**{**fields, **over}))
    db.commit()


def test_threats_keep_to_one_app_and_leave_servers_out(db: Session) -> None:
    c = _admin()
    shop, blog, _ = _two_projects(db)
    on_shop = add_threat(db, "GHSA-shop-shop-shop")
    on_blog = add_threat(db, "GHSA-blog-blog-blog")
    on_box = add_threat(db, "GHSA-boxx-boxx-boxx")
    _match(db, on_shop.id, shop.id)
    _match(db, on_blog.id, blog.id, name="express")
    _match(db, on_box.id, 1, source_type="server_package", ecosystem="Debian", name="openssl")

    assert _get(c, "/api/threats/summary")["affects"] == 3
    # A project keeps every server's, as before.
    assert _get(c, "/api/threats/summary", project_id=shop.project_id)["affects"] == 3
    one = _get(c, "/api/threats/summary", app_id=shop.id)
    assert one["affects"] == 1 and one["packages"]["update"] == 1
    listed = _get(c, "/api/threats", app_id=shop.id, state="affects")
    assert [t["ref"] for t in listed["items"]] == ["GHSA-shop-shop-shop"]
    packages = _get(c, "/api/threats/packages", app_id=blog.id)
    assert [p["name"] for p in packages["items"]] == ["express"]
    advisories = _get(
        c, "/api/threats/packages/advisories", ecosystem="npm", name="lodash", app_id=blog.id
    )
    assert advisories["total"] == 0


def test_code_rows_list_apps_with_code_and_count_per_app(db: Session) -> None:
    c = _admin()
    shop, blog, admin = _two_projects(db)
    scanned = utcnow() - timedelta(hours=5)
    db.add(CheckResult(app_id=shop.id, source="code_scan", data={}, at=scanned))
    _issue(db, shop, "Key in code", source="code_scan", check_id="code.secret", severity="critical")
    _issue(db, shop, "Fixed one", source="code_scan", check_id="code.secret", status="fixed")
    _issue(db, shop, "Not code")
    threat = add_threat(db)
    _match(db, threat.id, shop.id)
    _match(db, threat.id, shop.id, version="4.17.19")  # the same advisory twice counts once
    _match(db, threat.id, admin.id, state="fixed")

    rows = {r["app_id"]: r for r in _get(c, "/api/monitoring/code")}
    # blog has no repo and was never scanned: it isn't an app with code.
    assert set(rows) == {shop.id, admin.id}
    assert rows[shop.id]["open_issues"] == {"critical": 1, "medium": 0, "info": 0}
    assert rows[shop.id]["advisories"] == 1 and rows[shop.id]["last_scan_at"] is not None
    assert rows[admin.id]["last_scan_at"] is None and rows[admin.id]["advisories"] == 0
    in_project = _get(c, "/api/monitoring/code", project_id=admin.project_id)
    assert [r["app_id"] for r in in_project] == [admin.id]
    assert _get(c, "/api/monitoring/code", app_id=blog.id) == []


def test_the_scoped_answers_need_a_login() -> None:
    assert client().get("/api/monitoring/code").status_code == 401
