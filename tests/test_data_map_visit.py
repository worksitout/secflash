"""Tests for the visitor data map in a real browser, against the fake test site's /dm/ pages: the
sender chain (a tag that loads a second script), the known email found plain, encoded and hashed
with nothing of it stored, the three consent phases, and the banner found by a known tool's
markup, by button words, by an admin's selectors, or not at all.

Uses: worker.jobs (page_visit, consent_visit), the fake test site, Chromium. Used by: pytest.
"""

import json
from typing import Any

from sqlalchemy.orm import Session

from app.models import CheckResult
from tests.helpers import client, setup_admin
from tests.site.data_map import ACCOUNT_PAGE, EMAIL
from tests.site.server import FakeSite
from worker.jobs.consent_visit import consent_visits
from worker.jobs.data_map.known import known_values
from worker.jobs.page_visit import visit
from worker.main import run_one

HOST = "127.0.0.1"
KNOWN = known_values({"email": EMAIL})


def _script(chain: tuple[str, ...]) -> list[str]:
    return [url.rsplit("/", 1)[1] for url in chain]


def test_sender_chain_and_known_value(allow_local: None, bad_app: FakeSite) -> None:
    v = visit(bad_app.url + ACCOUNT_PAGE, HOST, [], None, KNOWN)
    seen = v["sightings"]
    proven = [s for s in seen if s.proof == "proven"]
    assert {s.kind for s in proven} == {"email"}
    # Hashed three ways and URL-encoded in the address; as typed (and Base64) in the body.
    assert {(s.form, s.where) for s in proven} == {
        ("sha256", "address"),
        ("url_encoded", "address"),
        ("plain", "body"),
    }
    # The page loaded the tag, the tag loaded the pixel, the pixel sent the email.
    assert {tuple(_script(s.chain)) for s in proven} == {("tag.js", "pixel.js")}
    visitor = next(s for s in seen if s.kind == "visitor_id")
    assert _script(visitor.chain) == ["tag.js"] and visitor.where == "cookie _dm_vid"
    assert any(s.kind == "page_address_id" for s in seen)  # /dm/account/48213 went with it
    assert all(s.phase == "before" and s.host == "localhost" for s in seen)


def _asked(site: FakeSite, path: str, selectors: tuple[str, str] = ("", "")) -> Any:
    return consent_visits([site.url + path], HOST, [], None, KNOWN, selectors)


def test_banner_found_by_words(allow_local: None, bad_app: FakeSite) -> None:
    asked = _asked(bad_app, "/dm/words")
    assert asked.consent["how"] == "words" and asked.consent["tool"] == ""
    assert asked.consent["said_no"] and asked.consent["said_yes"]
    assert "error" not in asked.consent


def test_custom_banner_needs_the_admins_selectors(allow_local: None, bad_app: FakeSite) -> None:
    missed = _asked(bad_app, "/dm/custom")
    assert missed.consent["banner"] == "none" and missed.sightings == []
    asked = _asked(bad_app, "/dm/custom", ("#no-thanks", "#ok-go"))
    assert asked.consent["how"] == "selector"
    assert asked.consent["said_no"] and asked.consent["said_yes"]
    yes = {s.kind for s in asked.sightings if s.phase == "after_yes" and s.proof == "proven"}
    no = {s.kind for s in asked.sightings if s.phase == "after_no" and s.proof == "proven"}
    assert yes == {"email"} and no == set()


def test_no_banner_is_reported_as_no_banner(allow_local: None, bad_app: FakeSite) -> None:
    asked = _asked(bad_app, "/dm/plain")
    assert asked.consent["banner"] == "none"
    assert not asked.consent["said_no"] and not asked.consent["said_yes"]
    assert asked.sightings == []


def test_page_visit_stores_the_map_and_opens_issues(
    db: Session, allow_local: None, bad_app: FakeSite
) -> None:
    c = client()
    setup_admin(c)
    app = c.post("/api/apps", json={"url": bad_app.url}).json()
    body = {"key_pages": [bad_app.url + "/dm/shop"], "test_login_user": EMAIL}
    assert c.patch(f"/api/apps/{app['id']}", json=body).status_code == 200
    db.expire_all()
    c.post("/api/scans", json={"app_id": app["id"], "kind": "page_visit"})
    while run_one(db):
        pass
    res = (
        db.query(CheckResult)
        .filter_by(app_id=app["id"], source="page_visit")
        .order_by(CheckResult.id.desc())
        .first()
    )
    assert res is not None
    data = res.data["data_map"]
    assert data["consent"]["tool"] == "OneTrust" and data["consent"]["how"] == "tool"
    assert data["consent"]["said_no"] and data["consent"]["said_yes"]
    assert data["searched"] == ["email"]
    flows = {(f["kind"], f["proof"]): f for f in data["flows"]}
    # The tag's ping goes out whatever the visitor says; the email only after a yes.
    assert flows[("visitor_id", "seen")]["phases"] == ["before", "after_no", "after_yes"]
    assert flows[("email", "proven")]["phases"] == ["after_yes"]
    dest = data["destinations"][0]
    assert dest["unknown"] and dest["name"] == "localhost" and dest["company"] == ""
    sender = next(s for s in data["senders"] if not s["own"])
    assert sender["script"].endswith("/dm/tag.js") or sender["script"].endswith("/dm/pixel.js")
    # Only kinds of data are kept: never the value, in any form.
    stored = json.dumps(res.data).lower()
    assert "canary" not in stored and "vid-7f3a" not in stored
    issues = c.get("/api/issues", params={"app_id": app["id"]}).json()["items"]
    ids = {i["check_id"] for i in issues}
    assert {"privacy.sent_after_no", "privacy.sent_before_choice"} <= ids
    assert "canary" not in json.dumps(issues).lower()
    # At the next visit no banner is found, so nobody could say no. That proves nothing about
    # what a no stops: the issue stays open, it isn't taken for fixed.
    body = {"key_pages": [bad_app.url + "/dm/plain"]}
    assert c.patch(f"/api/apps/{app['id']}", json=body).status_code == 200
    c.post("/api/scans", json={"app_id": app["id"], "kind": "page_visit"})
    while run_one(db):
        pass
    issues = c.get("/api/issues", params={"app_id": app["id"]}).json()["items"]
    assert {i["status"] for i in issues if i["check_id"] == "privacy.sent_after_no"} == {"open"}
