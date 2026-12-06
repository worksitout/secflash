"""Test that a new third-party script stays an open issue while the page still loads it: the
next visit has it in its baseline, so not seeing it as "new" again must not mark it fixed.

Uses: worker.main.run_one, the fake test site. Used by: pytest.
"""

from sqlalchemy.orm import Session
from sqlalchemy.orm.attributes import flag_modified

from app.models import CheckResult
from tests.helpers import client, setup_admin
from tests.site.server import FakeSite
from worker.main import run_one


def _visit(c, db: Session, app_id: int) -> None:  # type: ignore[no-untyped-def]
    c.post("/api/scans", json={"app_id": app_id, "kind": "page_visit"})
    while run_one(db):
        pass


def test_new_script_source_stays_open_while_loaded(
    db: Session, allow_local: None, bad_app: FakeSite
) -> None:
    c = client()
    setup_admin(c)
    app_id = c.post("/api/apps", json={"url": bad_app.url}).json()["id"]
    _visit(c, db, app_id)
    # Pretend the first visit saw no third-party scripts, so the next one finds a "new" source.
    first = db.query(CheckResult).filter_by(app_id=app_id, source="page_visit").one()
    for page in first.data["pages"]:
        page["scripts"] = [s for s in page["scripts"] if not s["third_party"]]
    flag_modified(first, "data")
    db.commit()

    def new_sources() -> list[dict[str, object]]:
        issues = c.get("/api/issues", params={"app_id": app_id}).json()["items"]
        return [i for i in issues if i["check_id"] == "scripts.new_third_party"]

    _visit(c, db, app_id)
    found = new_sources()
    assert found  # the skimmer-style alert fired
    _visit(c, db, app_id)  # the script is still there, now in the baseline
    assert [i["id"] for i in new_sources()] == [i["id"] for i in found]  # still open
