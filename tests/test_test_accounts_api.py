"""Tests for an app's two test accounts and how the logged-in visit joins a report: saving and
reading (secrets never come back, are stored encrypted, members are refused), what is refused
(a login page on another site, a session with nothing pasted), a full report adding the visit
only once both accounts are set, nothing over MCP ever starting it, and the visitor data map
turning "Proven" where the visit saw an account's own value leave. No browser.

Uses: app.services (test_accounts, scans, inventory_data_map), app.mcptools.scans, tests.helpers.
Used by: pytest.
"""

import json

import pytest
from sqlalchemy.orm import Session

from app.models import App, AppTestAccount, CheckResult, Job
from app.services import inventory_data_map, test_accounts
from app.services.scans import ScanRefused, create_scan
from tests.helpers import client, invite_user, setup_admin
from tests.test_data_map import _map
from tests.threat_fakes import add_app

PASSWORD = "pw-of-the-test-account-1"
COOKIE = "sid=session-cookie-value-123456; theme=dark"
BEARER = "Bearer token-value-abcdef-123456"


def _form(name: str = "alice@shop.example") -> dict[str, str]:
    return {
        "method": "form",
        "login_url": "https://shop.example/login",
        "username": name,
        "password": PASSWORD,
    }


def test_save_read_and_remove_without_ever_returning_a_secret(db: Session) -> None:
    app = add_app(db)
    db.commit()
    c = client()
    setup_admin(c)
    url = f"/api/apps/{app.id}/test-accounts"
    assert c.get(url).json() == {"a": None, "b": None, "ready": False}
    saved = c.put(f"{url}/a", json={**_form(), "user_selector": "#email"})
    assert saved.status_code == 200, saved.text
    session = {"method": "session", "cookie": COOKIE, "authorization": f"Authorization: {BEARER}"}
    both = c.put(f"{url}/b", json={**session, "api_origin": "https://api.shop.example/v1"})
    assert both.status_code == 200, both.text
    body = both.json()
    assert body["ready"] is True
    assert body["a"]["password_set"] and body["a"]["user_selector"] == "#email"
    assert body["b"]["cookie_set"] and body["b"]["authorization_set"]
    assert body["b"]["api_origin"] == "https://api.shop.example"
    for secret in (PASSWORD, "session-cookie-value-123456", "token-value-abcdef-123456"):
        assert secret not in both.text and secret not in c.get(url).text
        assert secret not in c.get(f"/api/apps/{app.id}").text
    # Encrypted at rest.
    rows = db.query(AppTestAccount).filter_by(app_id=app.id).all()
    assert len(rows) == 2
    assert not any(s in json.dumps([r.secret_enc for r in rows]) for s in (PASSWORD, "session"))
    # The worker gets them decrypted; the pasted "Authorization:" name is dropped.
    loaded = test_accounts.load(db, app)
    assert loaded is not None
    a, b = loaded
    assert a.password == PASSWORD and b.authorization == BEARER and b.cookie == COOKIE
    # Saving again without the password keeps it; an empty one is refused.
    kept = c.put(f"{url}/a", json={**_form("alice2@shop.example"), "password": None})
    assert kept.status_code == 200 and kept.json()["a"]["password_set"]
    assert c.put(f"{url}/a", json={**_form(), "password": ""}).status_code == 422
    gone = c.delete(f"{url}/b").json()
    assert gone["b"] is None and gone["ready"] is False


@pytest.mark.parametrize(
    ("body", "word"),
    [
        ({"method": "form", "login_url": "https://evil.example/login"}, "must be on"),
        ({"method": "form", "login_url": "ftp://shop.example/login"}, "full address"),
        ({"method": "form", "login_url": "https://shop.example/login"}, "name and password"),
        ({"method": "session"}, "Paste"),
        ({"method": "session", "cookie": "no-pairs-here"}, "name=value"),
        ({"method": "session", "cookie": "a=1", "api_origin": "http://169.254.169.254"}, "API"),
        ({"method": "session", "authorization": "Bearer x\ny"}, "one line"),
    ],
)
def test_refuses_what_cant_work(db: Session, body: dict[str, str], word: str) -> None:
    app = add_app(db)
    db.commit()
    c = client()
    setup_admin(c)
    r = c.put(f"/api/apps/{app.id}/test-accounts/a", json=body)
    assert r.status_code == 422 and word in r.text


def test_admins_only_and_only_slots_a_and_b(db: Session) -> None:
    app = add_app(db)
    db.commit()
    admin = client()
    setup_admin(admin)
    member, _ = invite_user(admin)
    url = f"/api/apps/{app.id}/test-accounts"
    assert member.get(url).status_code == 403
    assert member.put(f"{url}/a", json=_form()).status_code == 403
    assert member.delete(f"{url}/a").status_code == 403
    assert admin.put(f"{url}/c", json=_form()).status_code == 422


def _both(db: Session, app: App) -> None:
    test_accounts.store(db, app, "a", _form())
    test_accounts.store(db, app, "b", _form("bob@shop.example"))
    db.commit()


def _kinds(db: Session, scan_id: int) -> set[str]:
    return {j.kind for j in db.query(Job).filter_by(scan_id=scan_id)}


def test_full_report_adds_the_visit_once_both_accounts_are_set(db: Session) -> None:
    app = add_app(db)
    db.commit()
    assert "access_check" not in _kinds(db, create_scan(db, app, "full").id)
    with pytest.raises(ScanRefused, match="two test accounts"):
        create_scan(db, app, "access_check")
    test_accounts.store(db, app, "a", _form())
    assert "access_check" not in _kinds(db, create_scan(db, app, "full").id)  # one isn't enough
    _both(db, app)
    full = create_scan(db, app, "full", trigger="schedule")
    assert "access_check" in _kinds(db, full.id)
    job = db.query(Job).filter_by(scan_id=full.id, kind="access_check").one()
    assert job.heavy is True  # waits for the one heavy slot, like the page visit
    assert _kinds(db, create_scan(db, app, "headers").id) == {"headers"}


def test_never_over_mcp(db: Session) -> None:
    from app.mcptools.scans import SCAN_CHECKS

    assert "access_check" not in SCAN_CHECKS
    app = add_app(db)
    _both(db, app)
    assert "access_check" not in _kinds(db, create_scan(db, app, "full", trigger="mcp").id)
    with pytest.raises(ScanRefused, match="from the dashboard"):
        create_scan(db, app, trigger="mcp", kinds=["headers", "access_check"])
    with pytest.raises(ScanRefused, match="from the dashboard"):
        create_scan(db, app, "access_check", trigger="mcp")


def test_login_page_follows_the_app_to_a_new_address(db: Session) -> None:
    app = add_app(db)
    _both(db, app)
    test_accounts.move(db, app, "https://shop.example", "https://new.example")
    rows = db.query(AppTestAccount).filter_by(app_id=app.id).all()
    assert {r.login_url for r in rows} == {"https://new.example/login"}


def test_data_map_turns_proven_where_the_visit_saw_it_leave(db: Session) -> None:
    app = add_app(db)
    stored = _map()
    seen = next(f for f in stored["flows"] if f["proof"] != "proven")
    db.add(CheckResult(app_id=app.id, source="page_visit", data={"pages": [], "data_map": stored}))
    db.commit()
    before = inventory_data_map.data_map(db, app)["flows"]
    key = (seen["destination"], seen["kind"])
    assert next(f for f in before if (f["destination"], f["kind"]) == key)["proof"] == "seen"
    sent = [{"destination": key[0], "kind": key[1], "hashed": False, "form": "plain"}]
    db.add(CheckResult(app_id=app.id, source="access_check", data={"sent_while_signed_in": sent}))
    db.commit()
    after = inventory_data_map.data_map(db, app)["flows"]
    flow = next(f for f in after if (f["destination"], f["kind"]) == key)
    assert flow["proof"] == "proven" and flow["form"] == "plain"
    others = [f for f in after if (f["destination"], f["kind"]) != key]
    assert [f["proof"] for f in others] == [
        f["proof"] for f in before if (f["destination"], f["kind"]) != key
    ]
