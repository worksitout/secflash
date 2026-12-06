"""Tests for scores and the Home summary API.

Uses: core.scoring, app.routes.home. Used by: pytest.
"""

from sqlalchemy.orm import Session

from app.models import App
from app.services.findings import record_results
from app.services.projects import default_project
from core.findings import Category, FindingIn, Severity
from core.scoring import scores
from tests.helpers import client, setup_admin


def test_scores() -> None:
    s = scores(
        [("security", "critical"), ("email", "medium"), ("speed", "critical")], 64.4, 0.998, True
    )
    assert s == {
        "speed": 64,
        "security": 75,
        "email": 92,
        "uptime": 100,
        "re_exposure": None,
        "overall": 83,
    }
    # The RE exposure score joins the overall once an RE check has run.
    s2 = scores([], 100, 1.0, True, re_exposure=40)
    assert s2["re_exposure"] == 40 and s2["overall"] == 88
    empty = scores([], None, None, False)
    assert empty["speed"] is None and empty["email"] is None and empty["security"] == 100


def test_home(db: Session) -> None:
    c = client()
    setup_admin(c)
    app = App(
        project_id=default_project(db).id,
        name="shop",
        url="https://shop.example",
        host="shop.example",
    )
    db.add(app)
    db.commit()
    record_results(
        db,
        app,
        "headers",
        [
            FindingIn(
                check_id="headers.hsts_missing",
                category=Category.security,
                severity=Severity.critical,
                title="Missing HSTS",
                location="https://shop.example/",
            ),
            FindingIn(
                check_id="headers.referrer_policy_missing",
                category=Category.security,
                severity=Severity.info,
                title="Missing Referrer-Policy",
                location="https://shop.example/",
            ),
        ],
    )
    db.commit()
    h = c.get("/api/home").json()
    assert h["top_fixes"][0]["title"] == "Missing HSTS"
    card = h["apps"][0]
    assert card["app"]["name"] == "shop" and card["scores"]["security"] == 74
    assert card["open_issues"]["critical"] == 1
    assert card["uptime"]["available"] is False  # no Gatus in tests
    assert c.get(f"/api/apps/{app.id}/summary").json()["app_id"] == app.id
