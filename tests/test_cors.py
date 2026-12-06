"""Tests for the CORS check: what each answer earns, a direct run against the bad and good fake
sites (an echoed origin with credentials, * with credentials, the null origin, a preflight-only
API), and a run through the job queue with the page visit's API calls, scan scope and keep-open.

Uses: worker.jobs.security.cors, core.targets, the fake test site. Used by: pytest.
"""

from sqlalchemy.orm import Session

from app.models import App, CheckResult, Finding
from core.codes import resolve
from core.targets import guarded_client
from tests.helpers import client, setup_admin
from tests.site.server import FakeSite
from worker.jobs.security.cors import FOREIGN, Seen, classify, findings_for, probe
from worker.main import run_one


def test_classify() -> None:
    def s(foreign: tuple[str, bool], null: tuple[str, bool] = ("", False)) -> list[str]:
        return classify(Seen("u", {"foreign": foreign, "null": null}))

    assert s((FOREIGN, True)) == ["cors.reflect_credentials"]
    assert s((FOREIGN, False)) == ["cors.reflect_any"]
    assert s(("*", True)) == ["cors.wildcard_credentials"]
    assert s(("*", False)) == []  # plain * is ZAP's SF-SEC-603, not repeated here
    assert s(("https://app.example.com", True)) == []  # a fixed own origin is the right setup
    assert s(("", False), ("null", True)) == ["cors.null_origin"]


def test_codes() -> None:
    assert resolve("cors.reflect_credentials").code == "SF-SEC-111"
    assert resolve("cors.wildcard_credentials").code == "SF-SEC-112"
    assert resolve("cors.null_origin").code == "SF-SEC-113"
    assert resolve("cors.reflect_any").code == "SF-SEC-114"


def _run(url: str) -> list:  # type: ignore[type-arg]
    seens = []
    with guarded_client(timeout=5, only_hosts=["127.0.0.1"]) as c:
        for path in ("/", "/api/me", "/api/orders"):
            s = probe(c, url + path)
            if s is not None:
                seens.append(s)
    return findings_for(url, seens)


def test_bad_site(allow_local: None) -> None:
    with FakeSite("bad") as site:
        out = {f.check_id: f for f in _run(site.url)}
    assert set(out) == {
        "cors.reflect_credentials",
        "cors.wildcard_credentials",
        "cors.null_origin",
    }
    refl = out["cors.reflect_credentials"]
    assert refl.severity == "critical" and refl.location == site.url
    # /api/orders sends no CORS header on GET; its preflight (OPTIONS) does.
    assert refl.evidence["urls"] == [site.url + "/api/me", site.url + "/api/orders"]
    assert refl.evidence["allow_credentials"] is True
    assert out["cors.wildcard_credentials"].evidence["urls"] == [site.url + "/"]
    # The null origin with credentials allowed is critical.
    assert out["cors.null_origin"].severity == "critical"


def test_good_site_is_silent(allow_local: None) -> None:
    with FakeSite("good") as site:
        assert _run(site.url) == []


def _visit(db: Session, app_id: int, calls: list[str]) -> None:
    db.add(CheckResult(app_id=app_id, source="page_visit", data={"pages": [{"api_calls": calls}]}))
    db.flush()


def test_through_the_queue(db: Session, allow_local: None) -> None:
    with FakeSite("bad") as site:
        c = client()
        setup_admin(c)
        app_id = c.post("/api/apps", json={"url": site.url}).json()["id"]
        # The page visit saw an API call on the app and one on another host (never asked).
        _visit(db, app_id, [site.url + "/api/me", "http://other.example/api/x"])
        r = c.post("/api/scans", json={"app_id": app_id, "kinds": ["cors"]})
        assert r.status_code == 201, r.json()
        while run_one(db):
            pass
        open_ids = {
            f.check_id: f for f in db.query(Finding).filter_by(app_id=app_id, status="open")
        }
        assert {"cors.reflect_credentials", "cors.null_origin", "cors.wildcard_credentials"} <= set(
            open_ids
        )
        assert open_ids["cors.reflect_credentials"].evidence["urls"] == [site.url + "/api/me"]
        result = db.query(CheckResult).filter_by(app_id=app_id, source="cors").one()
        assert result.data["asked"] == 2 and result.data["api_calls"] is True

        # The owner excludes the API: it isn't asked, and its finding stays open (not fixed).
        app = db.get(App, app_id)
        assert app is not None
        app.scope_exclude = "/api/*"
        db.flush()
        c.post("/api/scans", json={"app_id": app_id, "kinds": ["cors"]})
        while run_one(db):
            pass
        db.expire_all()
        still = {f.check_id for f in db.query(Finding).filter_by(app_id=app_id, status="open")}
        assert "cors.reflect_credentials" in still and "cors.wildcard_credentials" in still
