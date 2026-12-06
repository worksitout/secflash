"""Test that key and library issues in a script the JS check couldn't read this time (cache file
gone, over the file cap, its page failed to load) stay open instead of being marked fixed, and
that such a partial read leaves the threat inventory alone.

Uses: worker.jobs.js_checks, app.services.findings, the db fixture, tests.threat_fakes.
Used by: pytest.
"""

from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import App, CheckResult, Finding, InventoryItem, ThreatMatch
from app.services.findings import record_results
from core.findings import Category, FindingIn, Severity
from tests.helpers import client, setup_admin
from tests.threat_fakes import add_app, add_threat
from worker.jobs.base import JobContext
from worker.jobs.js_checks import SOURCE, run_js_checks
from worker.jobs.threats import inventory
from worker.jobs.threats.inventory import APP_FRONTEND, Item


def test_unread_scripts_keep_their_issues(db: Session) -> None:
    c = client()
    setup_admin(c)
    app_id = c.post("/api/apps", json={"url": "https://shop.example"}).json()["id"]
    app = db.get(App, app_id)
    assert app is not None
    gone = "https://shop.example/app.js"
    capped = "https://cdn.example/extra.js"
    record_results(
        db,
        app,
        SOURCE,
        [
            FindingIn(
                check_id="keys.stripe_secret",
                category=Category.security,
                severity=Severity.critical,
                title="Secret key in public JS",
                location=f"{url}#stripe:sk_l…abcd",
            )
            for url in (gone, capped)
        ],
    )
    db.add(
        CheckResult(
            app_id=app.id,
            source="page_visit",
            data={
                "js_files": [{"url": gone, "sha256": "0" * 64, "page": "https://shop.example/"}],
                "pages": [{"url": "https://shop.example/", "scripts": [{"url": capped}]}],
                "errors": [],
            },
        )
    )
    db.commit()
    run_js_checks(JobContext(db=db, job=None, app=app, scan=None))
    db.commit()
    assert {f.status for f in db.query(Finding).filter_by(source=SOURCE)} == {"open"}


def _has_lodash_match(db: Session, visit: dict[str, Any]) -> tuple[App, ThreatMatch]:
    """An app whose last scan found lodash with an open match, and a new visit to judge."""
    app = add_app(db)
    inventory.save_items(db, APP_FRONTEND, app.id, [Item("npm", "lodash", "4.17.20")])
    match = ThreatMatch(
        threat_id=add_threat(db).id,
        source_type=APP_FRONTEND,
        source_id=app.id,
        ecosystem="npm",
        name="lodash",
        version="4.17.20",
        state="affects",
    )
    db.add_all([match, CheckResult(app_id=app.id, source="page_visit", data=visit)])
    db.commit()
    return app, match


@pytest.mark.parametrize(
    "visit",
    [
        pytest.param(
            {"js_files": [], "pages": [], "errors": ["https://shop.example/: timed out"]},
            id="a page failed",
        ),
        pytest.param(
            {
                "js_files": [],
                "pages": [{"url": "https://shop.example/", "scripts": [{"url": "https://x/a.js"}]}],
                "errors": [],
            },
            id="a script over the cap",
        ),
        pytest.param(
            {
                "js_files": [{"url": "https://x/a.js", "sha256": "0" * 64}],
                "pages": [],
                "errors": [],
            },
            id="a script gone from the cache",
        ),
    ],
)
def test_a_partial_read_keeps_the_inventory_and_its_match(
    db: Session, visit: dict[str, Any]
) -> None:
    app, match = _has_lodash_match(db, visit)
    run_js_checks(JobContext(db=db, job=None, app=app, scan=None))
    db.commit()
    db.expire_all()
    assert match.state == "affects" and match.fixed_at is None
    assert db.scalars(select(InventoryItem.name)).all() == ["lodash"]


def test_a_full_read_without_the_library_closes_its_match(db: Session) -> None:
    app, match = _has_lodash_match(db, {"js_files": [], "pages": [], "errors": []})
    run_js_checks(JobContext(db=db, job=None, app=app, scan=None))
    db.commit()
    db.expire_all()
    assert match.state == "fixed"
    assert db.scalars(select(InventoryItem.name)).all() == []
